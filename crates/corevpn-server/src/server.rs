//! VPN Server Implementation
//!
//! Handles OpenVPN-compatible connections with TLS and OAuth2 authentication.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use bytes::Bytes;
use parking_lot::RwLock;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tracing::{debug, error, info, trace, warn};
use tun::Device as TunDevice;

use corevpn_protocol::OPENVPN_PING_PAYLOAD;

/// How many client names a warning about lost revocations lists
const LACKING_NAMES_SHOWN: usize = 20;

use corevpn_config::{ConnectionLogMode, ServerConfig};
use corevpn_core::{AddressPool, SessionManager};
use corevpn_crypto::{CipherSuite, HmacAuth, parse_static_key};
use corevpn_protocol::{
    OpCode, ProcessedPacket, ProtocolSession, ProtocolState, TlsHandler, create_server_config,
    load_certs_from_pem, load_key_from_pem,
};

use crate::connection_log::{
    Anonymizer, AuthMethod, ConnectionEvent, ConnectionEventBuilder, ConnectionId,
    ConnectionLogger, DisconnectReason, TransferStats, create_logger,
};

/// Active connection state
struct Connection {
    /// Protocol session
    protocol: ProtocolSession,
    /// TLS handler
    tls: Option<TlsHandler>,
    /// Last activity time
    last_activity: Instant,
    /// Connection start time
    connected_at: Instant,
    /// Peer address
    peer_addr: SocketAddr,
    /// Assigned VPN address (if authenticated); returned to the pool when
    /// the connection is removed (see [`VpnServer::release_connection`])
    vpn_address: Option<corevpn_core::VpnAddress>,
    /// Connection ID for logging
    connection_id: ConnectionId,
    /// Username (if authenticated)
    username: Option<String>,
    /// Authentication method used
    auth_method: AuthMethod,
    /// Transfer statistics
    stats: TransferStats,
    /// Pending PUSH_REPLY string (waiting for OAuth authentication)
    pending_push_reply: Option<String>,
    /// OAuth state token for this connection
    oauth_state: Option<String>,
    /// TLS records from a peer that has not yet shown it receives our
    /// packets: buffered, not processed, so spoofed sources cannot make the
    /// server run (post-quantum) handshakes
    unconfirmed_tls: Vec<Bytes>,
    /// The data cipher pushed at connect time: renegotiations keep it (the
    /// client keeps using it whatever its new key_method lists)
    data_cipher: Option<String>,
    /// Framing of post-handshake control messages
    control_framing: ControlFraming,
    /// The start of the client's key_method, while the rest is to come
    partial_key_method: Vec<u8>,
    /// Counted in `VpnServer::admitted_sessions` (its TLS handshake started)
    tls_admitted: bool,
    /// Negotiated cipher name (stored for deferred PUSH_REPLY)
    negotiated_cipher: Option<String>,
    /// Identity from the verified client certificate
    cert_identity: Option<corevpn_crypto::CertificateIdentity>,
    /// Set when the peer was refused: the session only delivers the
    /// refusal (TLS alert or AUTH_FAILED) until it is acknowledged, then
    /// [`send_control_timers`] removes it
    closing: Option<(Instant, DisconnectReason)>,
    /// A new session from the same address (a hard reset with another
    /// session ID: a restarted client, or a spoofed or replayed packet).
    /// Control packets with its session ID go to it, and it replaces this
    /// session only once its TLS handshake has authenticated a client
    /// certificate ([`promote_successor`]), so such a packet cannot end a
    /// live session.
    successor: Option<Box<Connection>>,
    /// Whether the client's key_method for the current key is still to
    /// come: the plaintext after it (e.g. PUSH_REQUEST) is not key_method
    awaiting_key_method: bool,
    /// This successor uses its predecessor's VPN address (the pool was
    /// full): it takes the address over on promotion, and releasing the
    /// successor alone must not return the address to the pool
    shares_predecessor_address: bool,
}

impl Connection {
    fn new(peer_addr: SocketAddr, cipher_suite: CipherSuite, connection_id: ConnectionId) -> Self {
        Self {
            protocol: ProtocolSession::new_server(cipher_suite),
            tls: None,
            last_activity: Instant::now(),
            connected_at: Instant::now(),
            peer_addr,
            vpn_address: None,
            connection_id,
            username: None,
            auth_method: AuthMethod::Unknown,
            stats: TransferStats::default(),
            pending_push_reply: None,
            oauth_state: None,
            unconfirmed_tls: Vec::new(),
            data_cipher: None,
            control_framing: ControlFraming::default(),
            partial_key_method: Vec::new(),
            tls_admitted: false,
            negotiated_cipher: None,
            cert_identity: None,
            closing: None,
            successor: None,
            awaiting_key_method: true,
            shares_predecessor_address: false,
        }
    }

    /// The session a control packet belongs to: the successor if the packet
    /// carries its session ID, otherwise this one
    fn route(&mut self, session_id: Option<&[u8; 8]>) -> &mut Connection {
        let to_successor = session_id.is_some()
            && self
                .successor
                .as_ref()
                .is_some_and(|s| s.protocol.remote_session_id() == session_id);
        if to_successor {
            return self.successor.as_deref_mut().expect("checked above");
        }
        self
    }

    fn touch(&mut self) {
        self.last_activity = Instant::now();
    }

    fn is_stale(&self, timeout: Duration) -> bool {
        self.last_activity.elapsed() > timeout
    }

    fn duration(&self) -> Duration {
        self.connected_at.elapsed()
    }

    fn add_bytes_rx(&mut self, bytes: u64) {
        self.stats.bytes_rx += bytes;
        self.stats.packets_rx += 1;
    }

    fn add_bytes_tx(&mut self, bytes: u64) {
        self.stats.bytes_tx += bytes;
        self.stats.packets_tx += 1;
    }
}

/// Connection map type
type ConnectionMap = Arc<RwLock<HashMap<SocketAddr, Connection>>>;

/// OAuth authentication completion message
pub struct AuthCompleted {
    /// OAuth state token
    pub state: String,
    /// Authenticated user email
    pub email: String,
}

/// Pending OAuth auth info (shared between HTTP server and VPN)
pub struct PendingOAuth {
    pub peer_addr: SocketAddr,
}

/// Shared OAuth state between HTTP handler and VPN server
pub type PendingOAuthMap = Arc<RwLock<HashMap<String, PendingOAuth>>>;

/// How often the revoked-clients file is re-read, and connected sessions
/// are checked against it
const REVOCATION_REFRESH: Duration = Duration::from_secs(5);

/// Revocation check backed by the revoked-clients file.
///
/// Handshakes consult an in-memory copy, so no file I/O happens on the
/// handshake path (which runs under the global connections lock). A
/// background task calls [`Self::refresh`] every [`REVOCATION_REFRESH`],
/// so a revocation written by `corevpn-server revoke` or a separate web
/// UI process applies within a few seconds, without a restart.
#[derive(Debug)]
struct FileRevocationCheck {
    path: PathBuf,
    /// Raw file contents last read, and the list enforced: every revocation
    /// seen since startup (see [`Self::refresh`])
    state: parking_lot::RwLock<(Vec<u8>, corevpn_config::RevocationList)>,
    /// The enforced list by name (revoked through which generation), so a
    /// check is a lookup, not a scan of the list
    index: parking_lot::RwLock<HashMap<String, u64>>,
    /// Last read error reported, so a lasting one is logged once
    read_error: parking_lot::Mutex<Option<String>>,
}

impl FileRevocationCheck {
    /// Load the list; fails if the file exists but cannot be parsed
    fn load(path: PathBuf) -> Result<Self> {
        // Only a file known to be absent: one that cannot be reached (e.g.
        // a permission error) is a read error below, not a missing list
        if matches!(path.try_exists(), Ok(false)) {
            warn!(
                "Revocation list {} does not exist: no client is revoked. If clients \
                 were revoked before, check the volume or path (security.revocation_list, \
                 COREVPN_REVOCATION_LIST).",
                path.display()
            );
        }
        let bytes = Self::read(&path)
            .with_context(|| format!("Failed to read the revocation list {}", path.display()))?;
        let list = Self::parse(&path, &bytes)
            .map_err(|e| anyhow::anyhow!("Failed to load revocation list: {}", e))?;
        Ok(Self {
            path,
            index: parking_lot::RwLock::new(Self::index(&list)),
            state: parking_lot::RwLock::new((bytes, list)),
            read_error: parking_lot::Mutex::new(None),
        })
    }

    fn index(list: &corevpn_config::RevocationList) -> HashMap<String, u64> {
        let mut index = HashMap::new();
        for entry in &list.revoked {
            let through = index.entry(entry.name.clone()).or_insert(0);
            *through = (*through).max(entry.revoked_through_generation);
        }
        index
    }

    /// Current file contents; a missing file reads as empty. Read as the
    /// web UI reads it (its directory is another user's): a regular file,
    /// without blocking, at most corevpn_config::REVOCATION_LIST_LIMIT bytes
    fn read(path: &Path) -> std::io::Result<Vec<u8>> {
        match corevpn_config::generator::read_regular_file(
            path,
            corevpn_config::REVOCATION_LIST_LIMIT,
        ) {
            Ok(text) => Ok(text.into_bytes()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    fn parse(path: &Path, bytes: &[u8]) -> Result<corevpn_config::RevocationList> {
        if bytes.trim_ascii().is_empty() {
            return Ok(corevpn_config::RevocationList::default());
        }
        let parsed: corevpn_config::RevocationList = serde_json::from_slice(bytes)
            .map_err(|e| anyhow::anyhow!("{}: {}", path.display(), e))?;
        // One entry per name, at its highest generation, as
        // RevocationList::load reads it (a hand-merged file may repeat one)
        let mut list = corevpn_config::RevocationList::default();
        list.merge(&parsed);
        Ok(list)
    }

    /// Re-read the file (blocking I/O; call off the async runtime) and add
    /// its revocations to the enforced list. Revocations are never lifted
    /// (the tools only add to the list), so a missing, emptied or recreated
    /// file cannot un-revoke anyone; the server warns, once per change of
    /// the file, while the file lacks revocations it still enforces. On a
    /// read or parse error the enforced list is kept. Returns whether the
    /// enforced list changed.
    fn refresh(&self) -> bool {
        let bytes = match Self::read(&self.path) {
            Ok(bytes) => {
                *self.read_error.lock() = None;
                bytes
            }
            Err(e) => {
                let message = e.to_string();
                let mut last = self.read_error.lock();
                if last.as_deref() != Some(message.as_str()) {
                    warn!("Keeping previous revocation list: {}", message);
                    *last = Some(message);
                }
                return false;
            }
        };
        if bytes == self.state.read().0 {
            return false;
        }
        let file = match Self::parse(&self.path, &bytes) {
            Ok(list) => list,
            Err(e) => {
                // Remember these contents so this is reported once per
                // change of the file, not on every refresh
                warn!("Keeping previous revocation list: {}", e);
                self.state.write().0 = bytes;
                return false;
            }
        };
        let mut state = self.state.write();
        let mut enforced = state.1.clone();
        enforced.merge(&file);
        // By name (linear, also for large lists)
        let in_file = Self::index(&file);
        let missing = enforced
            .revoked
            .iter()
            .filter(|e| !in_file.contains_key(&e.name))
            .count();
        let lacking: Vec<&str> = enforced
            .revoked
            .iter()
            .filter(|e| {
                in_file
                    .get(&e.name)
                    .is_none_or(|&through| through < e.revoked_through_generation)
            })
            .map(|e| e.name.as_str())
            .collect();
        if !lacking.is_empty() {
            // A bounded sample: a lost large list must not make huge lines
            let shown = lacking.len().min(LACKING_NAMES_SHOWN);
            let more = if lacking.len() > shown {
                format!(" and {} more", lacking.len() - shown)
            } else {
                String::new()
            };
            warn!(
                "Revocation list {} lacks revocations this server enforces ({} \
                 missing, {} at an older generation: {}{}); they stay revoked until \
                 restart. If the file was lost or restored from a backup, revoke \
                 those clients again.",
                self.path.display(),
                missing,
                lacking.len() - missing,
                lacking[..shown].join(", "),
                more
            );
        }
        let changed = enforced != state.1;
        if changed {
            *self.index.write() = Self::index(&enforced);
        }
        *state = (bytes, enforced);
        changed
    }

    /// Whether a certificate with this identity is revoked
    ///
    /// A certificate without a readable Common Name is treated as revoked:
    /// no list entry could ever match it, and the client identity is its
    /// Common Name, so it must not connect (fail closed).
    fn is_identity_revoked(&self, identity: &corevpn_crypto::CertificateIdentity) -> bool {
        match &identity.common_name {
            Some(name) => self
                .index
                .read()
                .get(name)
                .is_some_and(|&through| identity.revocation_generation <= through),
            None => true,
        }
    }
}

impl corevpn_protocol::RevocationCheck for FileRevocationCheck {
    fn is_revoked(&self, end_entity: &rustls::pki_types::CertificateDer<'_>) -> bool {
        match corevpn_crypto::CertificateIdentity::from_der(end_entity) {
            Ok(identity) => self.is_identity_revoked(&identity),
            Err(_) => true, // unparseable: fail closed
        }
    }
}

/// Server state
pub struct VpnServer {
    config: ServerConfig,
    // Retained for future session lifecycle integration; not yet consulted.
    #[allow(dead_code)]
    session_manager: SessionManager,
    address_pool: AddressPool,
    connections: ConnectionMap,
    tls_config: Option<Arc<rustls::ServerConfig>>,
    /// Revoked-clients list, shared with the TLS client verifier
    revocation: Arc<FileRevocationCheck>,
    /// tls-auth HMAC key (loaded from ta.key)
    tls_auth_key: Option<Arc<[u8; 256]>>,
    /// Connection logger
    connection_logger: Arc<dyn ConnectionLogger>,
    /// Event anonymizer (if configured)
    anonymizer: Option<parking_lot::Mutex<Anonymizer>>,
    /// Pending OAuth authentications (state_token → peer info)
    pending_oauths: PendingOAuthMap,
    /// Sessions whose TLS handshake was admitted (counted against
    /// max_clients until removed: see `release_connection`)
    admitted_sessions: std::sync::atomic::AtomicUsize,
    /// Sessions created recently, oldest first (creation time, address,
    /// connection ID): the candidates for eviction at the unconfirmed
    /// session limit. Entries for sessions since confirmed or removed are
    /// skipped; none is older than the handshake window, after which an
    /// unconfirmed session has expired anyway. Locked after `connections`.
    recent_sessions:
        parking_lot::Mutex<std::collections::VecDeque<(Instant, SocketAddr, ConnectionId)>>,
    /// With tls-auth: the client session IDs of recent hard resets and where
    /// they came from, so a captured hard reset replayed from other
    /// (spoofed) addresses creates no sessions
    recent_hard_resets: parking_lot::Mutex<HashMap<[u8; 8], (SocketAddr, Instant)>>,
}

impl VpnServer {
    /// Return a removed connection's VPN address to the pool. Call for
    /// every connection taken out of (or replaced in) `connections`.
    fn release_connection(&self, conn: &Connection) {
        if let Some(addr) = &conn.vpn_address {
            if !conn.shares_predecessor_address {
                self.address_pool.release(addr);
            }
        }
        // Lock order: `connections` (held by callers) before `pending_oauths`
        if let Some(state) = &conn.oauth_state {
            self.pending_oauths.write().remove(state);
        }
        if let Some(successor) = &conn.successor {
            self.release_connection(successor);
        }
        // Callers hold the `connections` lock, as admissions do; the
        // decrement saturates at 0 regardless
        if conn.tls_admitted {
            let mut current = self.admitted_sessions.load(Ordering::Relaxed);
            while current > 0 {
                match self.admitted_sessions.compare_exchange_weak(
                    current,
                    current - 1,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        break;
                    }
                    Err(actual) => {
                        current = actual;
                    }
                }
            }
        }
    }

    /// Create a new VPN server
    pub async fn new(config: ServerConfig) -> Result<Self> {
        let session_lifetime_sec = config
            .oauth
            .as_ref()
            .map(|o| o.session_lifetime_sec as i64)
            .unwrap_or(86400);
        let session_manager = SessionManager::new(
            config.server.max_clients as usize,
            chrono::Duration::seconds(session_lifetime_sec),
        );

        let subnet = config
            .network
            .subnet
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid subnet: {}", e))?;

        let address_pool = AddressPool::new(Some(subnet), None)
            .map_err(|e| anyhow::anyhow!("Invalid address pool configuration: {}", e))?;

        // Load the revocation list and TLS configuration
        let revocation = Arc::new(FileRevocationCheck::load(config.revocation_list_path())?);
        let tls_config = Self::load_tls_config(&config, revocation.clone())?;

        // Load tls-auth key if enabled
        let tls_auth_key = Self::load_tls_auth_key(&config)?;

        // Initialize connection logger
        let connection_logger = create_logger(&config.logging).await?;

        // Log the logging mode for transparency
        match config.logging.connection_mode {
            ConnectionLogMode::None => {
                info!("Connection logging: DISABLED (ghost mode)");
            }
            ConnectionLogMode::Memory => {
                info!("Connection logging: memory only (not persisted)");
            }
            ConnectionLogMode::File => {
                info!("Connection logging: file-based");
            }
            ConnectionLogMode::Database => {
                info!("Connection logging: database-based");
            }
            ConnectionLogMode::Both => {
                info!("Connection logging: file + database");
            }
        }

        // Initialize anonymizer if any anonymization is configured
        let anonymizer = if config.logging.anonymization.hash_client_ips
            || config.logging.anonymization.truncate_client_ips
            || config.logging.anonymization.hash_usernames
            || config.logging.anonymization.round_timestamps
            || config.logging.anonymization.aggregate_transfer_stats
        {
            info!("Connection log anonymization: enabled");
            Some(parking_lot::Mutex::new(Anonymizer::new(
                config.logging.anonymization.clone(),
            )))
        } else {
            None
        };

        Ok(Self {
            config,
            session_manager,
            address_pool,
            connections: Arc::new(RwLock::new(HashMap::new())),
            tls_config,
            revocation,
            tls_auth_key,
            connection_logger,
            anonymizer,
            pending_oauths: Arc::new(RwLock::new(HashMap::new())),
            recent_sessions: parking_lot::Mutex::new(std::collections::VecDeque::new()),
            admitted_sessions: std::sync::atomic::AtomicUsize::new(0),
            recent_hard_resets: parking_lot::Mutex::new(HashMap::new()),
        })
    }

    /// Log a connection event, applying anonymization if configured
    async fn log_event(&self, event: ConnectionEvent) {
        let event = if let Some(ref anonymizer) = self.anonymizer {
            anonymizer.lock().anonymize(event)
        } else {
            event
        };

        if let Err(e) = self.connection_logger.log(event).await {
            warn!("Failed to log connection event: {}", e);
        }
    }

    fn load_tls_config(
        config: &ServerConfig,
        revocation: Arc<FileRevocationCheck>,
    ) -> Result<Option<Arc<rustls::ServerConfig>>> {
        // Check if certificates exist
        let cert_path = config.server_cert_path();
        let key_path = config.server_key_path();

        if !cert_path.exists() || !key_path.exists() {
            warn!("Server certificates not found, TLS disabled");
            return Ok(None);
        }

        let cert_pem = std::fs::read_to_string(&cert_path)
            .map_err(|e| anyhow::anyhow!("Failed to read server cert: {}", e))?;
        let key_pem = std::fs::read_to_string(&key_path)
            .map_err(|e| anyhow::anyhow!("Failed to read server key: {}", e))?;

        let certs = load_certs_from_pem(&cert_pem)
            .map_err(|e| anyhow::anyhow!("Failed to parse server cert: {}", e))?;
        let key = load_key_from_pem(&key_pem)
            .map_err(|e| anyhow::anyhow!("Failed to parse server key: {}", e))?;

        // Every client must present a certificate issued by our CA.
        let ca_pem = std::fs::read_to_string(config.ca_cert_path())
            .map_err(|e| anyhow::anyhow!("Failed to read CA cert: {}", e))?;
        let ca_certs = load_certs_from_pem(&ca_pem)
            .map_err(|e| anyhow::anyhow!("Failed to parse CA cert: {}", e))?;

        let tls_config = create_server_config(certs, key, ca_certs, Some(revocation))
            .map_err(|e| anyhow::anyhow!("Failed to create TLS config: {}", e))?;

        Ok(Some(tls_config))
    }

    /// The tls-auth key, or `None` (with a warning) where the web UI also
    /// issues without one: no file, or an empty one. One that cannot be
    /// read, is not a regular file, not UTF-8 text or over 64 KiB, or text
    /// that is not a whole static key, is an error, as for the web UI:
    /// running without tls-auth then would refuse every client it issues
    /// with it.
    ///
    /// Deliberate, also on upgrade: a root-only ta.key from an older install
    /// stops a server that starts as its own user, as the packaged units do
    /// (isolate-ca-key warns with the commands to fix it), rather than have
    /// it run without the tls-auth its clients use. A server started as
    /// root, as in a container, reads it before dropping privileges (the
    /// web UI then needs read access of its own). The upgrade never chowns
    /// it as root: the server's user could have put a hard link to any root
    /// file at that name.
    fn load_tls_auth_key(config: &ServerConfig) -> Result<Option<Arc<[u8; 256]>>> {
        if !config.security.tls_auth {
            return Ok(None);
        }

        let ta_path = config.ta_key_path();

        // (read as the web UI reads it for client configs, so both agree on
        // whether there is a key: a regular file, without blocking, at most
        // corevpn_config::TA_KEY_LIMIT bytes)
        match corevpn_config::generator::read_regular_file(&ta_path, corevpn_config::TA_KEY_LIMIT) {
            // (empty, e.g. an empty Secret value: no tls-auth, as the web UI
            // issues)
            Ok(pem) if pem.trim().is_empty() => {
                warn!("tls-auth enabled but {} is empty", ta_path.display());
                Ok(None)
            }
            // (anything else that is not a whole static key: refused, as the
            // web UI refuses to issue with it, rather than dropping the
            // tls-auth its clients use)
            Ok(pem) => match parse_static_key(&pem) {
                Ok(key) => {
                    info!("tls-auth key loaded from {:?}", ta_path);
                    Ok(Some(Arc::new(key)))
                }
                Err(e) => Err(anyhow::anyhow!(
                    "{} is not a whole OpenVPN static key ({e}): fix it (e.g. regenerate \
                     it with setup), or turn security.tls_auth off",
                    ta_path.display()
                )),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                warn!("tls-auth enabled but ta.key not found at {:?}", ta_path);
                Ok(None)
            }
            // (not a regular file, not text, or too large: refused like a
            // malformed key, never tls-auth quietly dropped)
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => Err(anyhow::anyhow!(
                "{} is not a usable tls-auth key ({e}): fix it (e.g. regenerate it \
                 with setup), or turn security.tls_auth off",
                ta_path.display()
            )),
            Err(e) => Err(anyhow::anyhow!(
                "Cannot read the tls-auth key {}: {e} (the web UI issues client \
                 configs with it, so the server must use it too)",
                ta_path.display()
            )),
        }
    }

    /// Get cipher suite from config
    fn get_cipher_suite(&self) -> CipherSuite {
        // (case-insensitive, as ServerConfig::validate accepts it)
        if self
            .config
            .security
            .cipher
            .to_ascii_lowercase()
            .contains("chacha")
        {
            CipherSuite::ChaCha20Poly1305
        } else {
            CipherSuite::Aes256Gcm
        }
    }
}

/// Run the VPN server
pub async fn run_server(config: ServerConfig) -> Result<()> {
    info!("CoreVPN Server starting...");
    info!("Listening on: {}", config.server.listen_addr);
    info!("Public host: {}", config.server.public_host);
    info!("VPN subnet: {}", config.network.subnet);

    // Set resource limits before binding
    set_resource_limits()?;

    let server = Arc::new(VpnServer::new(config.clone()).await?);

    // Bind UDP socket
    let socket = UdpSocket::bind(&config.server.listen_addr).await?;
    let socket = Arc::new(socket);

    // Create TUN device for data plane
    let subnet_net: ipnet::Ipv4Net = config
        .network
        .subnet
        .parse()
        .map_err(|e| anyhow::anyhow!("Invalid subnet for TUN: {}", e))?;
    let gateway_ip = server
        .address_pool
        .gateway_v4()
        .unwrap_or(Ipv4Addr::new(10, 8, 0, 1));

    let mut tun_config = tun::Configuration::default();
    tun_config.name("tun0");
    tun_config.address(gateway_ip);
    tun_config.netmask(subnet_net.netmask());
    tun_config.mtu(1500);
    tun_config.up();

    #[cfg(target_os = "linux")]
    tun_config.platform(|p| {
        p.packet_information(false); // No IFF_PI header
    });

    let tun_device = tun::create(&tun_config)
        .map_err(|e| anyhow::anyhow!("Failed to create TUN device: {}", e))?;
    let tun_name = tun_device
        .name()
        .map_err(|e| anyhow::anyhow!("Failed to get TUN device name: {}", e))?;
    info!(
        "TUN device created: {} (IP: {}/{})",
        tun_name,
        gateway_ip,
        subnet_net.prefix_len()
    );

    let tun_device = tun::AsyncDevice::new(tun_device)
        .map_err(|e| anyhow::anyhow!("Failed to create async TUN device: {}", e))?;

    // Enable IP forwarding
    if let Err(e) = std::fs::write("/proc/sys/net/ipv4/ip_forward", "1") {
        warn!(
            "Failed to enable IP forwarding (may already be enabled): {}",
            e
        );
    } else {
        info!("IP forwarding enabled");
    }

    // Set up NAT/masquerading
    let default_iface = get_default_interface().unwrap_or_else(|| "eth0".to_string());
    info!("Setting up NAT on interface: {}", default_iface);

    let _ = std::process::Command::new("iptables")
        .args([
            "-t",
            "nat",
            "-A",
            "POSTROUTING",
            "-s",
            &config.network.subnet,
            "-o",
            &default_iface,
            "-j",
            "MASQUERADE",
        ])
        .status();
    let _ = std::process::Command::new("iptables")
        .args([
            "-A",
            "FORWARD",
            "-i",
            &tun_name,
            "-o",
            &default_iface,
            "-j",
            "ACCEPT",
        ])
        .status();
    let _ = std::process::Command::new("iptables")
        .args([
            "-A",
            "FORWARD",
            "-i",
            &default_iface,
            "-o",
            &tun_name,
            "-m",
            "state",
            "--state",
            "RELATED,ESTABLISHED",
            "-j",
            "ACCEPT",
        ])
        .status();
    info!("NAT/masquerading configured");

    // Split TUN device into reader and writer halves
    let (mut tun_reader, tun_writer) = tokio::io::split(tun_device);

    // Channel for sending data to TUN device (avoids holding connection locks across await points)
    let (tun_write_tx, mut tun_write_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4096);

    // Spawn TUN writer task
    tokio::spawn(async move {
        let mut writer = tun_writer;
        while let Some(data) = tun_write_rx.recv().await {
            if let Err(e) = writer.write_all(&data).await {
                warn!("TUN write error: {}", e);
            }
        }
    });

    // The OAuth listener (possibly on a privileged port such as 443) and its
    // TLS key are set up while still privileged too
    let oauth_listener = match config.oauth.as_ref().filter(|o| o.enabled) {
        Some(oauth) => {
            // Fatal: without it every client would be sent a login URL
            // nothing serves, and wait until its setup deadline
            Some(
                bind_oauth_server(oauth.oauth_port, Path::new(&config.server.data_dir))
                    .await
                    .context("OAuth is enabled but its HTTPS server cannot start")?,
            )
        }
        None => None,
    };

    // Drop privileges after binding and TUN creation (if running as root)
    drop_privileges(&server.config)?;
    // (also a key left in the data directory after it was moved elsewhere)
    let ca_key = server.config.ca_key_path();
    let leftover = server.config.data_dir().join("ca.key");
    // (and a replaced key an interrupted `setup` kept beside either)
    let mut paths = vec![ca_key.clone()];
    // (the same file, however spelt, is no leftover)
    let same_file = {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::metadata(&leftover), std::fs::metadata(&ca_key)) {
            (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
            _ => leftover == ca_key,
        }
    };
    if !same_file {
        paths.push(leftover);
    }
    for path in paths {
        // (also a staged copy, or its temporary file, a killed `setup` left)
        for suffix in [".corevpn-old", ".new"] {
            let mut other = path.clone().into_os_string();
            other.push(suffix);
            warn_if_leftover_readable(Path::new(&other));
        }
        // (the data directory's ca.key, when the config names another:
        // a leftover, never to be used as the key)
        if path == ca_key {
            warn_if_ca_key_readable(&path);
        } else {
            warn_if_unused_key_readable(&path, &ca_key);
        }
        for temp in staged_temporaries(&path) {
            warn_if_leftover_readable(&temp);
        }
    }
    if server.config.security.tls_auth {
        share_ta_key(&server.config.ta_key_path(), service_group());
    }

    info!("Server ready, waiting for connections...");

    // Spawn cleanup task
    let server_cleanup = server.clone();
    let idle_timeout_sec = config.server.idle_timeout_sec;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            if idle_timeout_sec > 0 {
                cleanup_stale_connections(&server_cleanup, Duration::from_secs(idle_timeout_sec))
                    .await;
            }
        }
    });

    // Re-read the revocation list and drop sessions it now revokes
    let server_revocation = server.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(REVOCATION_REFRESH);
        loop {
            interval.tick().await;
            let check = server_revocation.revocation.clone();
            match tokio::task::spawn_blocking(move || check.refresh()).await {
                // Connected sessions only need re-checking when the list
                // changed (new ones are checked during their handshake)
                Ok(true) => disconnect_revoked_sessions(&server_revocation).await,
                Ok(false) => {}
                Err(_) => warn!("Revocation list refresh task failed"),
            }
        }
    });

    // Spawn log cleanup task
    let logger = server.connection_logger.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3600)); // Hourly
        loop {
            interval.tick().await;
            if let Err(e) = logger.cleanup().await {
                warn!("Log cleanup failed: {}", e);
            }
        }
    });

    // Channel for OAuth auth completion notifications
    let (auth_completed_tx, mut auth_completed_rx) =
        tokio::sync::mpsc::channel::<AuthCompleted>(32);

    // Start OAuth HTTP server if OAuth is enabled
    if let (Some(oauth_config), Some((listener, tls_acceptor))) =
        (config.oauth.clone(), oauth_listener)
    {
        let pending_oauths = server.pending_oauths.clone();
        let auth_tx = auth_completed_tx.clone();
        let oauth_base_url = build_oauth_base_url(&oauth_config, &config.server.public_host);

        tokio::spawn(async move {
            if let Err(e) = run_oauth_server(
                oauth_config,
                pending_oauths,
                auth_tx,
                oauth_base_url,
                listener,
                tls_acceptor,
            )
            .await
            {
                error!("OAuth HTTPS server error: {}", e);
            }
        });
        info!(
            "OAuth HTTPS server started on port {}",
            config.oauth.as_ref().unwrap().oauth_port
        );
    }

    // Main event loop: multiplex UDP recv, TUN read, and keepalive timer
    let mut udp_buf = vec![0u8; 65535];
    let mut tun_buf = vec![0u8; 65535];
    // The interval pushed to clients (see KEEPALIVE_PING_SEC)
    let mut ping_interval = tokio::time::interval(Duration::from_secs(KEEPALIVE_PING_SEC.into()));
    let mut retransmit_interval = tokio::time::interval(CONTROL_TIMER_INTERVAL);

    loop {
        tokio::select! {
            // Receive UDP packet from client
            result = socket.recv_from(&mut udp_buf) => {
                match result {
                    Ok((len, peer_addr)) => {
                        let packet_data = Bytes::copy_from_slice(&udp_buf[..len]);
                        if let Err(e) = handle_packet(&server, &socket, peer_addr, packet_data, &tun_write_tx).await {
                            // Packets anyone can forge (wrong session, replay,
                            // bad HMAC) must not flood the log at warn level
                            let forgeable = matches!(
                                e.downcast_ref::<corevpn_protocol::ProtocolError>(),
                                Some(
                                    corevpn_protocol::ProtocolError::InvalidSessionId
                                        | corevpn_protocol::ProtocolError::UnknownOpcode(_)
                                        | corevpn_protocol::ProtocolError::ReplayDetected
                                        | corevpn_protocol::ProtocolError::CryptoError(_)
                                        | corevpn_protocol::ProtocolError::KeyNotAvailable(_)
                                        | corevpn_protocol::ProtocolError::InvalidPacket(_)
                                        | corevpn_protocol::ProtocolError::PacketTooShort { .. }
                                )
                            );
                            if forgeable {
                                debug!("Dropped packet from {}: {}", peer_addr, e);
                            } else {
                                warn!("Packet handling error from {}: {}", peer_addr, e);
                            }
                        }
                    }
                    Err(e) => {
                        error!("UDP receive error: {}", e);
                    }
                }
            }
            // Read IP packet from TUN (outbound to client)
            result = tun_reader.read(&mut tun_buf) => {
                match result {
                    Ok(0) => {
                        warn!("TUN device closed");
                        break;
                    }
                    Ok(n) => {
                        let ip_packet = &tun_buf[..n];
                        if let Err(e) = handle_tun_packet(&server, &socket, ip_packet).await {
                            debug!("TUN packet handling error: {}", e);
                        }
                    }
                    Err(e) => {
                        error!("TUN read error: {}", e);
                    }
                }
            }
            // Retransmit unacknowledged control packets even when the peer
            // is silent (e.g. the last packet of a flight was lost)
            _ = retransmit_interval.tick() => {
                send_control_timers(&server, &socket).await;
            }
            // Send keepalive pings to established connections
            _ = ping_interval.tick() => {
                send_keepalive_pings(&server, &socket).await;
            }
            // Handle OAuth authentication completions
            Some(auth) = auth_completed_rx.recv() => {
                if let Err(e) = handle_auth_completed(&server, &socket, auth).await {
                    warn!("Failed to handle OAuth completion: {}", e);
                }
            }
        }
    }

    Ok(())
}

/// Control packets refusing a client after its key exchange: our key_method
/// first if not sent yet (OpenVPN reads the first plaintext as one), then
/// `AUTH_FAILED,<reason>`, which makes OpenVPN stop instead of reconnecting
fn auth_failed_packets(
    tls: &mut TlsHandler,
    protocol: &mut ProtocolSession,
    key_method: Option<corevpn_protocol::KeyMethodV2>,
    reason: &str,
) -> Vec<Bytes> {
    if let Some(km) = key_method {
        let _ = tls.write_plaintext(&km.encode(true));
    }
    let _ = tls.write_plaintext(format!("AUTH_FAILED,{}\0", reason).as_bytes());
    let mut packets = Vec::new();
    while let Ok(Some(out)) = tls.get_outgoing() {
        match protocol.create_control_packets(out) {
            Ok(ctrl) => packets.extend(ctrl),
            Err(_) => break,
        }
    }
    packets
}

/// The server's key_method_v2 message (fresh randoms; the server sends no
/// pre-master secret)
fn server_key_method(cipher: &str) -> corevpn_protocol::KeyMethodV2 {
    corevpn_protocol::KeyMethodV2 {
        pre_master: [0u8; 48], // not sent on wire (is_server=true)
        random1: corevpn_crypto::random_bytes(),
        random2: corevpn_crypto::random_bytes(),
        options: format!(
            "V4,dev-type tun,link-mtu 1560,tun-mtu 1500,proto UDPv4,cipher {},auth [null-digest],keysize 256,key-method 2,tls-server",
            cipher
        ),
        username: None,
        password: None,
        peer_info: None,
    }
}

/// Longest a key renegotiation may take (OpenVPN's default hand-window)
const RENEGOTIATION_WINDOW: Duration = Duration::from_secs(60);

/// How recently a confirmed successor must have been active to be kept
/// when another hard reset with a new session ID arrives
const SUCCESSOR_GRACE: Duration = Duration::from_secs(5);

/// Longest the initial TLS handshake may take (OpenVPN's default
/// hand-window)
const HANDSHAKE_WINDOW: Duration = Duration::from_secs(60);

/// Longest a session may take from its hard reset to carrying data: the key
/// exchange plus an OAuth login in the user's browser
const SETUP_WINDOW: Duration = Duration::from_secs(600);

/// Longest a refused session is kept to deliver its refusal
const REFUSAL_LINGER: Duration = Duration::from_secs(10);

/// How often control-channel retransmit timers are checked
const CONTROL_TIMER_INTERVAL: Duration = Duration::from_millis(500);

/// Send due control-channel retransmits, and queued control packets that
/// now fit in the send window, for every connection
async fn send_control_timers(server: &VpnServer, socket: &UdpSocket) {
    let mut dropped = Vec::new();
    let to_send: Vec<(SocketAddr, Bytes)> = {
        let mut map = server.connections.write();
        let mut out = Vec::new();
        // Why a session is done: its refusal was delivered (or given up
        // on), or its control packets went unacknowledged
        let finished_reason = |addr: &SocketAddr, conn: &Connection| {
            if let Some((since, reason)) = &conn.closing {
                let delivered = !conn.protocol.has_unacked_control_data();
                if delivered || conn.protocol.has_failed() || since.elapsed() > REFUSAL_LINGER {
                    return Some(reason.clone());
                }
                return None;
            }
            if conn.protocol.has_failed() {
                warn!("Dropping {}: control packets went unacknowledged", addr);
                return Some(DisconnectReason::ConnectionReset);
            }
            // Session setup that does not finish ends the session, whatever
            // the idle timeout: an initial TLS handshake (spoofed hard
            // resets, vanished clients) within HANDSHAKE_WINDOW, the key
            // exchange and any OAuth login within SETUP_WINDOW. Sessions
            // carrying data are past setup (renegotiation has its own
            // window).
            if !conn.protocol.carries_data() {
                let age = conn.connected_at.elapsed();
                let tls_pending = conn
                    .tls
                    .as_ref()
                    .is_some_and(|tls| !tls.is_handshake_complete());
                if (tls_pending && age > HANDSHAKE_WINDOW) || age > SETUP_WINDOW {
                    debug!("Dropping {}: session setup did not complete", addr);
                    return Some(DisconnectReason::ProtocolError);
                }
            }
            if conn
                .protocol
                .rekeying_for()
                .is_some_and(|elapsed| elapsed > RENEGOTIATION_WINDOW)
            {
                warn!("Dropping {}: key renegotiation did not complete", addr);
                return Some(DisconnectReason::RenegotiationFailure);
            }
            None
        };
        for (addr, conn) in map.iter_mut() {
            let reason = conn
                .successor
                .as_deref()
                .and_then(|successor| finished_reason(addr, successor));
            if let Some(reason) = reason {
                if let Some(successor) = conn.successor.take() {
                    server.release_connection(&successor);
                    dropped.push((*successor, reason));
                }
            }
        }
        let finished: Vec<_> = map
            .iter()
            .filter_map(|(addr, conn)| {
                finished_reason(addr, conn).map(|reason| (*addr, conn.connection_id, reason))
            })
            .collect();
        for (addr, connection_id, reason) in finished {
            dropped.extend(
                remove_connection_if(server, &mut map, &addr, connection_id)
                    .map(|conn| (conn, reason)),
            );
        }
        for (addr, conn) in map.iter_mut() {
            let sessions = std::iter::once(&mut conn.protocol)
                .chain(conn.successor.as_deref_mut().map(|s| &mut s.protocol));
            for protocol in sessions {
                match protocol.take_queued_control_packets() {
                    Ok(packets) => out.extend(packets.into_iter().map(|p| (*addr, p))),
                    Err(e) => warn!("Control packets for {}: {}", addr, e),
                }
                out.extend(protocol.get_retransmits().into_iter().map(|p| (*addr, p)));
            }
        }
        out
    };
    for (conn, reason) in &dropped {
        log_disconnect(server, conn, reason.clone()).await;
    }
    for (addr, packet) in to_send {
        if let Err(e) = socket.send_to(&packet, addr).await {
            debug!("Control retransmit to {} failed: {}", addr, e);
        }
    }
}

/// Drop connected sessions whose client certificate has been revoked
async fn disconnect_revoked_sessions(server: &VpnServer) {
    let removed = remove_connections_where(server, |conn| {
        conn.cert_identity
            .as_ref()
            .is_some_and(|id| server.revocation.is_identity_revoked(id))
    });
    for conn in &removed {
        warn!(
            "Disconnected {} ({:?}): client certificate revoked",
            conn.peer_addr, conn.username
        );
        log_disconnect(server, conn, DisconnectReason::AdminTerminated).await;
    }
}

/// Remove (under one write lock) every connection matching `selected`,
/// returning them so their disconnection can be logged afterwards. Removing
/// before logging means a connection is logged once, by whichever path
/// actually removed it.
fn remove_connections_where(
    server: &VpnServer,
    selected: impl Fn(&Connection) -> bool,
) -> Vec<Connection> {
    let mut map = server.connections.write();
    // Successors first, so a selected session is not replaced by a
    // successor that is itself selected
    let mut removed = Vec::new();
    for conn in map.values_mut() {
        if conn.successor.as_deref().is_some_and(&selected) {
            if let Some(successor) = conn.successor.take() {
                server.release_connection(&successor);
                removed.push(*successor);
            }
        }
    }
    let addrs: Vec<_> = map
        .iter()
        .filter(|(_, conn)| selected(conn))
        .map(|(addr, conn)| (*addr, conn.connection_id))
        .collect();
    removed.extend(
        addrs
            .into_iter()
            .filter_map(|(addr, id)| remove_connection_if(server, &mut map, &addr, id)),
    );
    removed
}

/// Remove the connection at `addr` if it is still the one identified by
/// `connection_id` (a new hard reset from the same address may have
/// replaced it since it was selected), returning its VPN address
fn remove_connection_if(
    server: &VpnServer,
    map: &mut HashMap<SocketAddr, Connection>,
    addr: &SocketAddr,
    connection_id: ConnectionId,
) -> Option<Connection> {
    if !map
        .get(addr)
        .is_some_and(|conn| conn.connection_id == connection_id)
    {
        return None;
    }
    take_connection(server, map, addr)
}

/// The keepalive ping interval pushed to clients (seconds): a live client
/// sends something at least this often
const KEEPALIVE_PING_SEC: u32 = 10;

/// The pushed `ping-restart` (seconds): a client that hears nothing from
/// the server for this long restarts its session
const KEEPALIVE_PING_RESTART_SEC: u32 = 60;

/// How long an established session may stay silent before it can give its
/// place to a new one at max_clients: the pushed ping-restart, after which
/// the client itself treats the session as dead (a live client that lost a
/// few keepalive pings is kept)
const SILENT_SESSION_LIMIT: Duration = Duration::from_secs(KEEPALIVE_PING_RESTART_SEC as u64);

/// At max_clients: remove the established session (other than at
/// `except`) silent the longest, if beyond [`SILENT_SESSION_LIMIT`].
/// Sessions waiting for an OAuth login are silent by design and kept.
fn evict_silent_session(
    server: &VpnServer,
    map: &mut HashMap<SocketAddr, Connection>,
    except: SocketAddr,
) -> Option<Connection> {
    let (addr, id) = map
        .iter()
        .filter(|(addr, c)| {
            **addr != except
                && c.tls_admitted
                && c.closing.is_none()
                && c.oauth_state.is_none()
                && c.protocol.state() == ProtocolState::Established
                && c.last_activity.elapsed() > SILENT_SESSION_LIMIT
                // Its successor would take its place (counted, refused or
                // not): no room made
                && !c.successor.as_ref().is_some_and(|s| s.tls_admitted)
        })
        .max_by_key(|(_, c)| c.last_activity.elapsed())
        .map(|(addr, c)| (*addr, c.connection_id))?;
    remove_connection_if(server, map, &addr, id)
}

/// Remove the session at `addr` and release its resources. A provisional
/// successor (see [`Connection::successor`]) takes its place: the old
/// session is gone, so it has nothing left to protect.
fn take_connection(
    server: &VpnServer,
    map: &mut HashMap<SocketAddr, Connection>,
    addr: &SocketAddr,
) -> Option<Connection> {
    let mut conn = map.remove(addr)?;
    let successor = conn.successor.take();
    if let Some(mut successor) = successor {
        // An address the successor shares becomes its own
        if std::mem::take(&mut successor.shares_predecessor_address) {
            conn.vpn_address = None;
        }
        server.release_connection(&conn);
        map.insert(*addr, *successor);
    } else {
        server.release_connection(&conn);
    }
    Some(conn)
}

/// TLS record: a fatal handshake_failure alert, sent to a client refused
/// because the server is full (max_clients)
const FULL_SERVER_ALERT: &[u8] = &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];

/// Replace the session at `peer_addr` with its successor `successor_id`
/// once the successor's TLS handshake has completed (a verified, unrevoked
/// client certificate)
async fn promote_successor(server: &VpnServer, peer_addr: SocketAddr, successor_id: ConnectionId) {
    let old = {
        let mut map = server.connections.write();
        let Some(existing) = map.get_mut(&peer_addr) else {
            return;
        };
        let ready = existing.successor.as_ref().is_some_and(|s| {
            s.connection_id == successor_id
                && s.closing.is_none()
                && s.tls
                    .as_ref()
                    .is_some_and(|tls| tls.is_handshake_complete())
        });
        if !ready {
            return;
        }
        let Some(mut successor) = existing.successor.take() else {
            return;
        };
        let shared = std::mem::take(&mut successor.shares_predecessor_address);
        let Some(mut old) = map.insert(peer_addr, *successor) else {
            return;
        };
        if shared {
            // The address now belongs to the successor
            old.vpn_address = None;
        }
        server.release_connection(&old);
        old
    };
    info!(
        "New session from {} authenticated; it replaces the previous one",
        peer_addr
    );
    log_disconnect(server, &old, DisconnectReason::ConnectionReset).await;
}

/// Whether an IP packet's source address is one assigned to the client
fn source_is_client_address(packet: &[u8], address: Option<&corevpn_core::VpnAddress>) -> bool {
    let Some(address) = address else {
        return false;
    };
    match packet.first().map(|b| b >> 4) {
        Some(4) => packet
            .get(12..16)
            .is_some_and(|src| address.ipv4.is_some_and(|ip| ip.octets().as_slice() == src)),
        Some(6) => packet
            .get(8..24)
            .is_some_and(|src| address.ipv6.is_some_and(|ip| ip.octets().as_slice() == src)),
        _ => false,
    }
}

/// Most TLS data buffered for a peer that has not confirmed it receives our
/// packets (the protocol layer accepts no more than this before confirmation)
const UNCONFIRMED_TLS_LIMIT: usize = 16 * 1024;

/// Splits post-handshake control plaintext into NUL-terminated messages
#[derive(Default)]
struct ControlFraming {
    /// An incomplete (not yet NUL-terminated) message
    pending: Vec<u8>,
    /// Discarding the rest of an overlong message (up to its NUL)
    discarding: bool,
}

impl ControlFraming {
    /// Add `plaintext` and return the complete (NUL-terminated) messages;
    /// an unterminated tail waits for the rest of its message, and an
    /// overlong one is dropped through its NUL
    fn complete(&mut self, plaintext: &[u8], peer_addr: SocketAddr) -> Vec<u8> {
        let mut pending = std::mem::take(&mut self.pending);
        pending.extend_from_slice(plaintext);
        if self.discarding {
            // The rest of an overlong message: up to its NUL
            match pending.iter().position(|&b| b == 0) {
                Some(end) => {
                    pending.drain(..=end);
                    self.discarding = false;
                }
                None => pending.clear(),
            }
        }
        let complete = pending.iter().rposition(|&b| b == 0).map_or(0, |i| i + 1);
        let tail = pending.split_off(complete);
        if tail.len() <= CONTROL_MESSAGE_LIMIT {
            self.pending = tail;
        } else {
            debug!("Dropping an overlong control message from {}", peer_addr);
            self.discarding = true;
        }
        pending
    }
}

/// Most sessions (including successors) created within the handshake window
/// before the oldest still unconfirmed one is evicted: each holds some
/// state, and spoofed source addresses could otherwise create them without
/// limit
const MAX_UNCONFIRMED_SESSIONS: usize = 1024;

/// Largest difference between a tls-auth hard reset's time and ours: older
/// (or later) ones are refused as possible replays. As tolerant as the 1 h
/// certificate backdating, for clients with unsynchronized clocks.
const HARD_RESET_CLOCK_SKEW: Duration = Duration::from_secs(3600);

/// How long a tls-auth hard reset's session ID is remembered (replays from
/// other addresses are ignored): as long as its time stays acceptable
const HARD_RESET_MEMORY: Duration = Duration::from_secs(2 * 3600);

/// Most hard reset session IDs remembered
const MAX_REMEMBERED_HARD_RESETS: usize = 131_072;

/// Longest incomplete control message kept while waiting for its end
const CONTROL_MESSAGE_LIMIT: usize = 64 * 1024;

/// Session ID of a control packet (it follows the opcode in every control
/// packet format, with or without tls-auth)
fn control_session_id(data: &[u8]) -> Option<[u8; 8]> {
    data.get(1..9)?.try_into().ok()
}

/// Log a removed connection's disconnection event
async fn log_disconnect(server: &VpnServer, conn: &Connection, reason: DisconnectReason) {
    let event = ConnectionEventBuilder::with_id(conn.connection_id).disconnected(
        conn.peer_addr,
        conn.username.clone(),
        reason,
        conn.duration(),
        Some(conn.stats.clone()),
    );
    server.log_event(event).await;
}

/// Cleanup stale connections
async fn cleanup_stale_connections(server: &VpnServer, timeout: Duration) {
    // A session waiting for its user's OAuth login is silent (its client
    // waits too): it is given the setup window, as its setup deadline does
    let removed = remove_connections_where(server, |conn| {
        let allowed = if conn.oauth_state.is_some() {
            timeout.max(SETUP_WINDOW)
        } else {
            timeout
        };
        conn.is_stale(allowed)
    });
    if removed.is_empty() {
        return;
    }
    for conn in &removed {
        log_disconnect(server, conn, DisconnectReason::IdleTimeout).await;
    }
    info!("Cleaned up {} stale connections", removed.len());
}

async fn handle_packet(
    server: &VpnServer,
    socket: &UdpSocket,
    peer_addr: SocketAddr,
    data: Bytes,
    tun_write_tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }

    // Parse packet opcode
    let opcode = OpCode::from_byte(data[0])?;
    trace!("Received {} from {}", opcode, peer_addr);

    // Debug: hex dump first bytes of every control packet
    if opcode.is_control() {
        let hex: String = data
            .iter()
            .take(64)
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" ");
        trace!(
            "Raw {} packet from {} ({} bytes): {}{}",
            opcode,
            peer_addr,
            data.len(),
            hex,
            if data.len() > 64 { "..." } else { "" }
        );
    }

    match opcode {
        OpCode::HardResetClientV2 | OpCode::HardResetClientV3 => {
            handle_hard_reset(server, socket, peer_addr, &data).await?;
        }
        OpCode::ControlV1 | OpCode::AckV1 | OpCode::SoftResetV1 => {
            handle_control_packet(server, socket, peer_addr, &data).await?;
        }
        OpCode::DataV1 | OpCode::DataV2 => {
            handle_data_packet(server, socket, peer_addr, &data, tun_write_tx).await?;
        }
        _ => {
            debug!("Unhandled opcode: {}", opcode);
        }
    }

    Ok(())
}

async fn handle_hard_reset(
    server: &VpnServer,
    socket: &UdpSocket,
    peer_addr: SocketAddr,
    data: &[u8],
) -> Result<()> {
    // A hard reset from an address with a live session is either a retry
    // of that session's (or its successor's) hard reset — our response or
    // its ACK was lost: re-ACK and resend the response, freshly wrapped so
    // tls-auth peers do not drop it as a replay — or one with a new session
    // ID. That may be a restarted client or a spoofed or replayed packet, so
    // it starts a provisional successor that replaces the live session only
    // once it authenticates (see `Connection::successor`). The reply is
    // built under the lock and sent after it is released (no sync lock
    // across .await).
    enum Action {
        Reply(Option<Bytes>),
        StartSuccessor,
        Replace,
    }
    let session_id = control_session_id(data);
    let action = {
        let mut connections = server.connections.write();
        match connections.get_mut(&peer_addr) {
            // However long it has been idle: an unauthenticated hard reset
            // must not end it (idle sessions expire through cleanup)
            Some(existing) => {
                let target = existing.route(session_id.as_ref());
                match target.protocol.process_packet(data) {
                    Ok(ProcessedPacket::RepeatedHardReset) => Action::Reply(
                        target
                            .protocol
                            .resend_hard_reset_response()
                            .or_else(|| target.protocol.create_ack_packet()),
                    ),
                    Ok(ProcessedPacket::NewSessionHardReset) => {
                        // A successor that is making progress (its peer
                        // confirmed it receives our packets, so not an
                        // off-path spoofer) is not discarded for another
                        let progressing = existing.successor.as_ref().is_some_and(|s| {
                            s.protocol.peer_confirmed() && !s.is_stale(SUCCESSOR_GRACE)
                        });
                        if progressing {
                            debug!(
                                "Ignoring hard reset from {}: a new session is in progress",
                                peer_addr
                            );
                            Action::Reply(None)
                        } else {
                            Action::StartSuccessor
                        }
                    }
                    Ok(_) => Action::Reply(None),
                    Err(e) => {
                        debug!("Ignoring hard reset from {}: {}", peer_addr, e);
                        Action::Reply(None)
                    }
                }
            }
            None => Action::Replace,
        }
    };
    let as_successor = match action {
        Action::Reply(reply) => {
            if let Some(packet) = reply {
                debug!("Answering repeated hard reset from {}", peer_addr);
                // Only logged if it fails: the client retries
                if let Err(e) = socket.send_to(&packet, peer_addr).await {
                    debug!("Hard reset answer to {} failed: {}", peer_addr, e);
                }
            }
            return Ok(());
        }
        Action::StartSuccessor => true,
        Action::Replace => false,
    };

    // Not validated yet (tls-auth, time, replay): debug only, as anyone can
    // send these; the accepted ones are logged below
    debug!(
        "Hard reset from {}{}",
        peer_addr,
        if as_successor {
            " (a new session for this address)"
        } else {
            ""
        }
    );

    // Create connection ID for logging
    let event_builder = ConnectionEventBuilder::new();
    let connection_id = event_builder.connection_id();

    let cipher_suite = server.get_cipher_suite();
    let mut conn = Connection::new(peer_addr, cipher_suite, connection_id);

    // Enable tls-auth if key is loaded
    if let Some(ref ta_key) = server.tls_auth_key {
        match HmacAuth::from_ta_key(ta_key, true, None) {
            Ok(hmac_auth) => {
                conn.protocol.set_tls_auth(hmac_auth);
            }
            Err(e) => {
                warn!("Failed to create HMAC auth for {}: {}", peer_addr, e);
            }
        }
    }

    // Process hard reset (validated, e.g. its tls-auth HMAC, before it can
    // affect other sessions)
    let _result = conn.protocol.process_packet(data)?;

    // A tls-auth hard reset seen recently from another address is a replay
    // (a real client keeps its address while it retries)
    if server.tls_auth_key.is_some() {
        // Only recent hard resets: older ones could no longer be told apart
        // from replays (the memory below is bounded in time)
        let sent = corevpn_protocol::PacketHeader::parse(data, true)
            .ok()
            .and_then(|(header, _)| header.timestamp);
        let unix_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if !sent.is_some_and(|t| u64::from(t).abs_diff(unix_now) <= HARD_RESET_CLOCK_SKEW.as_secs())
        {
            debug!(
                "Ignoring hard reset from {}: tls-auth time {:?} is more than {:?} from ours",
                peer_addr, sent, HARD_RESET_CLOCK_SKEW
            );
            return Ok(());
        }
        if let Some(id) = session_id {
            let now = Instant::now();
            let mut recent = server.recent_hard_resets.lock();
            if let Some(&(addr, at)) = recent.get(&id) {
                if addr != peer_addr && now.duration_since(at) < HARD_RESET_MEMORY {
                    debug!("Ignoring replayed hard reset from {}", peer_addr);
                    return Ok(());
                }
            }
            if recent.len() >= MAX_REMEMBERED_HARD_RESETS {
                recent.retain(|_, (_, at)| now.duration_since(*at) < HARD_RESET_MEMORY);
                if recent.len() >= MAX_REMEMBERED_HARD_RESETS {
                    // Only key holders or captured packets get here: keep
                    // the newer half (older ones are closer to being
                    // refused by their time anyway)
                    let mut times: Vec<Instant> = recent.values().map(|(_, at)| *at).collect();
                    let middle = times.len() / 2;
                    let (_, &mut cutoff, _) = times.select_nth_unstable(middle);
                    recent.retain(|_, (_, at)| *at >= cutoff);
                }
            }
            recent.insert(id, (peer_addr, now));
        }
    }

    if as_successor {
        // debug: without tls-auth anyone can send these (spoofed address)
        debug!(
            "New session from {} (replaces the current one once authenticated)",
            peer_addr
        );
    } else {
        info!("New connection from {}", peer_addr);
    }

    // Log connection attempt if configured
    if server.config.logging.connection_events.attempts {
        let event = event_builder.attempt(peer_addr);
        server.log_event(event).await;
    }

    // Initialize TLS handler if we have TLS config
    if let Some(ref tls_config) = server.tls_config {
        let tls = TlsHandler::new(tls_config.clone())
            .map_err(|e| anyhow::anyhow!("TLS init failed: {}", e))?;
        conn.tls = Some(tls);
    }

    // Send hard reset response (resent by `resend_hard_reset_response`
    // while unacknowledged)
    let response = conn.protocol.create_hard_reset_response()?;

    // Store the session: as the live session's successor, or replacing a
    // stale session (or none)
    let (replaced, evicted) = {
        let mut connections = server.connections.write();
        let evicted = make_room_for_unconfirmed(
            server,
            &mut connections,
            peer_addr,
            as_successor,
            connection_id,
        );
        let replaced = match connections.get_mut(&peer_addr) {
            Some(existing) if as_successor => {
                existing.successor.replace(Box::new(conn)).map(|old| *old)
            }
            _ => connections.insert(peer_addr, conn),
        };
        // Released under the lock, as every session is
        if let Some(old) = &replaced {
            server.release_connection(old);
        }
        (replaced, evicted)
    };
    if let Some(conn) = evicted {
        log_disconnect(server, &conn, DisconnectReason::SessionTimeout).await;
    }
    if let Some(mut old) = replaced {
        let successor = old.successor.take();
        log_disconnect(server, &old, DisconnectReason::ConnectionReset).await;
        if let Some(successor) = successor {
            log_disconnect(server, &successor, DisconnectReason::ConnectionReset).await;
        }
    }

    // After the session is stored: a failed send is only logged (the
    // response is resent while unacknowledged, see
    // `resend_hard_reset_response`), not a reason to drop the session
    match socket.send_to(&response, peer_addr).await {
        Ok(_) => {
            debug!("Sent hard reset response to {}", peer_addr);
        }
        Err(e) => {
            debug!("Hard reset response to {} failed: {}", peer_addr, e);
        }
    }

    Ok(())
}

/// Bound the sessions spoofed hard resets can create: at the limit the
/// oldest unconfirmed one makes room (a real client confirms within a round
/// trip, so a spoofed flood cannot lock real clients out). Nothing is
/// evicted when the new session replaces an unconfirmed one at `peer_addr`.
/// Records the new session (`connection_id`) as a recent one, and returns
/// the evicted session, to be logged once the lock is released.
fn make_room_for_unconfirmed(
    server: &VpnServer,
    connections: &mut HashMap<SocketAddr, Connection>,
    peer_addr: SocketAddr,
    as_successor: bool,
    connection_id: ConnectionId,
) -> Option<Connection> {
    let replaces_unconfirmed = connections.get(&peer_addr).is_some_and(|existing| {
        let replaced = if as_successor {
            existing.successor.as_deref()
        } else {
            Some(existing)
        };
        replaced.is_some_and(|c| !c.protocol.peer_confirmed())
    });
    // Which session (main or successor at an address) has this ID, if it
    // still awaits confirmation
    let unconfirmed =
        |connections: &HashMap<SocketAddr, Connection>, addr: &SocketAddr, id: ConnectionId| {
            connections.get(addr).and_then(|c| {
                if c.connection_id == id {
                    (!c.protocol.peer_confirmed()).then_some(false)
                } else {
                    c.successor
                        .as_deref()
                        .filter(|s| s.connection_id == id && !s.protocol.peer_confirmed())
                        .map(|_| true)
                }
            })
        };
    let mut recent = server.recent_sessions.lock();
    recent.push_back((Instant::now(), peer_addr, connection_id));
    // Older entries are confirmed or expired
    while recent
        .front()
        .is_some_and(|(at, _, _)| at.elapsed() > HANDSHAKE_WINDOW)
    {
        recent.pop_front();
    }
    // Replacing an unconfirmed session frees its place, leaving a stale
    // entry: once those add up to an eighth of the limit, entries of
    // sessions since confirmed, replaced or removed are dropped (amortized:
    // each run frees at least that many)
    if recent.len() > MAX_UNCONFIRMED_SESSIONS + MAX_UNCONFIRMED_SESSIONS / 8 {
        recent.retain(|(_, addr, id)| {
            *id == connection_id || unconfirmed(connections, addr, *id).is_some()
        });
    }
    if replaces_unconfirmed {
        return None;
    }
    // Stale entries at the front are skipped; the queue may still over-count
    // (stale entries further back), so a session may be evicted somewhat
    // early under a burst of real clients
    while recent.len() > MAX_UNCONFIRMED_SESSIONS {
        let Some((_, addr, id)) = recent.pop_front() else {
            break;
        };
        let Some(is_successor) = unconfirmed(connections, &addr, id) else {
            continue;
        };
        debug!(
            "{} recent sessions: dropping the oldest unconfirmed one ({})",
            recent.len() + 1,
            addr
        );
        return if is_successor {
            connections
                .get_mut(&addr)
                .and_then(|c| c.successor.take())
                .map(|successor| {
                    server.release_connection(&successor);
                    *successor
                })
        } else {
            remove_connection_if(server, connections, &addr, id)
        };
    }
    None
}

async fn handle_control_packet(
    server: &VpnServer,
    socket: &UdpSocket,
    peer_addr: SocketAddr,
    data: &[u8],
) -> Result<()> {
    // A silent session removed to make room for this one (max_clients):
    // logged however the packet's handling ends
    let mut evicted_for_room = None;
    let result =
        handle_control_packet_locked(server, socket, peer_addr, data, &mut evicted_for_room).await;
    if let Some(conn) = &evicted_for_room {
        info!(
            "Dropping {} (silent for {}s) to make room for {}",
            conn.peer_addr,
            conn.last_activity.elapsed().as_secs(),
            peer_addr
        );
        log_disconnect(server, conn, DisconnectReason::IdleTimeout).await;
    }
    // A session whose control channel is full (its peer stopped ACKing)
    // cannot finish what it was doing: rather than leave it half set up
    // (keys or an address but no PUSH_REPLY) until its setup deadline, it is
    // closed, and the control timer removes it and releases its address
    if let Err(e) = &result {
        if matches!(
            e.downcast_ref::<corevpn_protocol::ProtocolError>(),
            Some(corevpn_protocol::ProtocolError::ControlChannelFull(_))
        ) {
            let ack = {
                let mut connections = server.connections.write();
                connections.get_mut(&peer_addr).and_then(|c| {
                    let conn = c.route(control_session_id(data).as_ref());
                    if conn.closing.is_none() {
                        conn.closing = Some((Instant::now(), DisconnectReason::ProtocolError));
                    }
                    // The ACKs this packet earned still go out
                    conn.protocol.create_ack_packet()
                })
            };
            if let Some(ack) = ack {
                let _ = socket.send_to(&ack, peer_addr).await;
            }
        }
    }
    result
}

async fn handle_control_packet_locked(
    server: &VpnServer,
    socket: &UdpSocket,
    peer_addr: SocketAddr,
    data: &[u8],
    evicted_for_room: &mut Option<Connection>,
) -> Result<()> {
    // Collect data we need to send while holding the lock
    let packets_to_send: Vec<Bytes>;
    let mut log_events: Vec<ConnectionEvent> = Vec::new();
    // Set when the peer is refused (TLS failure, no acceptable cipher). The
    // connection is marked closing right away (under the lock), so it only
    // delivers the refusal and is removed once that is acknowledged.
    let mut refusal: Option<String> = None;
    let session_id = control_session_id(data);
    // The session this packet went to: if it is a successor whose TLS
    // handshake just completed, it replaces the live session
    let candidate: ConnectionId;
    'locked: {
        // Scope for the write lock - release before any awaits
        let mut connections = server.connections.write();
        // A successor may take over its predecessor's VPN address if the
        // pool is full (the predecessor is replaced once it authenticates)
        let mut predecessor_address = None;
        // A successor replacing a session that counts against max_clients
        // (admitted, not refused) takes its place in the count
        let mut replaces_counted = false;
        let mut conn = match connections.get_mut(&peer_addr) {
            Some(c) => {
                let (main_id, main_address) = (c.connection_id, c.vpn_address);
                let main_counted = c.tls_admitted && c.closing.is_none();
                let routed = c.route(session_id.as_ref());
                if routed.connection_id != main_id {
                    predecessor_address = main_address;
                    replaces_counted = main_counted;
                }
                routed
            }
            None => {
                debug!("No session for {}", peer_addr);
                return Ok(());
            }
        };

        // A refused session starts no renegotiation: that would reset the
        // reliable layer and discard the refusal still being delivered. Its
        // soft resets are acknowledged and ignored, the ACKs they carry
        // still processed (so the refusal is seen as delivered).
        if conn.closing.is_some() {
            conn.protocol.refuse_renegotiation();
        }

        // Process control packet
        let result = conn.protocol.process_packet(data)?;
        // TLS work only for a confirmed peer (a real client's first TLS
        // packet normally carries the confirming ACK); records buffered
        // before then are processed once it is confirmed, even by a packet
        // that carries no TLS data
        let result = if !conn.protocol.peer_confirmed() {
            match result {
                ProcessedPacket::TlsData(records) => {
                    let buffered: usize = conn.unconfirmed_tls.iter().map(Bytes::len).sum();
                    let incoming: usize = records.iter().map(Bytes::len).sum();
                    if buffered + incoming <= UNCONFIRMED_TLS_LIMIT {
                        conn.unconfirmed_tls.extend(records);
                    } else {
                        // The protocol layer bounds what it accepts, so this
                        // is not expected; dropping ACKed data would break
                        // the TLS stream, so the session ends instead
                        debug!("Too much TLS data from unconfirmed peer {}", peer_addr);
                        conn.closing = Some((Instant::now(), DisconnectReason::ProtocolError));
                        conn.unconfirmed_tls.clear();
                    }
                    ProcessedPacket::None
                }
                other => other,
            }
        } else if !conn.unconfirmed_tls.is_empty() {
            let mut records = std::mem::take(&mut conn.unconfirmed_tls);
            match result {
                ProcessedPacket::TlsData(more) => {
                    records.extend(more);
                    ProcessedPacket::TlsData(records)
                }
                ProcessedPacket::None => ProcessedPacket::TlsData(records),
                other => {
                    conn.unconfirmed_tls = records;
                    other
                }
            }
        } else {
            result
        };
        // Only a packet the session accepted, from its own peer, keeps it
        // alive (forged packets must not stop it from going stale)
        if session_id.as_ref() == conn.protocol.remote_session_id() {
            conn.touch();
        }
        candidate = conn.connection_id;

        let mut pending_packets = Vec::new();

        // A refused session only finishes delivering its refusal: the ACKs
        // in this packet may have freed window room for the rest of it
        if conn.closing.is_some() {
            pending_packets.extend(conn.protocol.take_queued_control_packets()?);
            pending_packets.extend(conn.protocol.create_ack_packet());
            packets_to_send = pending_packets;
            break 'locked;
        }

        // A peer that has not confirmed it receives our packets (its ACK of
        // our hard reset response may have been lost) gets that response
        // again: one packet out per packet in, so no amplification, and it
        // lets the client re-ACK so the handshake can continue
        if !conn.protocol.peer_confirmed() {
            pending_packets.extend(conn.protocol.resend_hard_reset_response());
        }

        match result {
            ProcessedPacket::TlsData(records) => {
                debug!(
                    "Received {} TLS record(s) from {} (total {} bytes)",
                    records.len(),
                    peer_addr,
                    records.iter().map(|r| r.len()).sum::<usize>()
                );
                for (i, rec) in records.iter().enumerate() {
                    if rec.len() >= 5 {
                        let content_type = rec[0];
                        let tls_version = u16::from_be_bytes([rec[1], rec[2]]);
                        let record_len = u16::from_be_bytes([rec[3], rec[4]]);
                        debug!(
                            "  TLS record[{}]: content_type={} version=0x{:04x} len={} raw_len={}",
                            i,
                            content_type,
                            tls_version,
                            record_len,
                            rec.len()
                        );
                    } else {
                        debug!("  TLS record[{}]: too short ({} bytes)", i, rec.len());
                    }
                }

                // A session's TLS handshake starts only if the server has
                // room (max_clients); a successor replacing a counted
                // session (e.g. a restarted client) may go one over, as it
                // takes that session's place
                if !conn.tls_admitted {
                    let max = server.config.server.max_clients as usize;
                    // Full: the session may take the place of a silent one
                    // (e.g. of a client that restarted from another port),
                    // now that its packet was validated and its peer
                    // confirmed. Only when one eviction makes room: above
                    // the limit (a successor exempted, see below) it would
                    // drop a session and still refuse this one.
                    if !replaces_counted && server.admitted_sessions.load(Ordering::Relaxed) == max
                    {
                        *evicted_for_room =
                            evict_silent_session(server, &mut connections, peer_addr);
                        conn = connections
                            .get_mut(&peer_addr)
                            .expect("sessions at peer_addr are never evicted")
                            .route(session_id.as_ref());
                    }
                    if !replaces_counted && server.admitted_sessions.load(Ordering::Relaxed) >= max
                    {
                        conn.closing = Some((Instant::now(), DisconnectReason::ServerDisconnect));
                        refusal = Some(format!(
                            "{} refused: the server is full (max_clients {})",
                            peer_addr, max
                        ));
                        // A fatal handshake_failure alert (plaintext, as no
                        // keys exist yet), delivered like any refusal, so
                        // the client fails now instead of at its hand-window;
                        // without running the (costly) TLS handshake
                        pending_packets.extend(
                            conn.protocol
                                .create_control_packets(Bytes::from_static(FULL_SERVER_ALERT))?,
                        );
                        pending_packets.extend(conn.protocol.create_ack_packet());
                        packets_to_send = pending_packets;
                        break 'locked;
                    }
                    conn.tls_admitted = true;
                    server.admitted_sessions.fetch_add(1, Ordering::Relaxed);
                }

                // Pass TLS records to TLS handler
                if let Some(ref mut tls) = conn.tls {
                    debug!(
                        "Feeding {} TLS record(s) to TLS handler for {}",
                        records.len(),
                        peer_addr
                    );
                    let handshaking = tls.is_handshaking();
                    if let Err(e) = tls.process_tls_records(records) {
                        // Logged once, as the refusal below (client-driven:
                        // e.g. a revoked certificate, so not at error level)
                        // rustls queued an alert (e.g. certificate_revoked);
                        // it is sent below with the ACKs, so the client
                        // learns why instead of timing out
                        if handshaking {
                            conn.closing = Some((Instant::now(), DisconnectReason::AuthFailure));
                            refusal = Some(format!(
                                "TLS handshake refused (e.g. revoked or untrusted certificate): {}",
                                e
                            ));
                        } else {
                            conn.closing = Some((Instant::now(), DisconnectReason::ProtocolError));
                            refusal = Some(format!("TLS error on an established session: {}", e));
                        }
                    }

                    // If TLS handler wants to write, get the data and split
                    // into MTU-safe control channel packets
                    while tls.wants_write() {
                        if let Some(tls_out) = tls
                            .get_outgoing()
                            .map_err(|e| anyhow::anyhow!("TLS outgoing failed: {}", e))?
                        {
                            debug!(
                                "Sending {} bytes of TLS data to {} (splitting if needed)",
                                tls_out.len(),
                                peer_addr
                            );
                            // Wrap TLS data in control packets, splitting large
                            // payloads to avoid IP fragmentation
                            let ctrl_packets = conn.protocol.create_control_packets(tls_out)?;
                            debug!(
                                "Split into {} control packet(s) for {}",
                                ctrl_packets.len(),
                                peer_addr
                            );
                            pending_packets.extend(ctrl_packets);
                        } else {
                            break;
                        }
                    }

                    // Check if handshake is complete - handle both initial completion
                    // (TlsHandshake → KeyExchange) and deferred KM2 reading (already KeyExchange)
                    // Not for a session refused just above: it only delivers
                    // the alert
                    let should_try_km = conn.closing.is_none()
                        && conn.awaiting_key_method
                        && tls.is_handshake_complete()
                        && matches!(
                            conn.protocol.state(),
                            ProtocolState::TlsHandshake
                                | ProtocolState::KeyExchange
                                | ProtocolState::Rekeying
                        );
                    if should_try_km {
                        // The certificate was checked for revocation when it
                        // arrived; check again now (the list may have changed
                        // while the handshake ran, and the periodic re-check
                        // only covers sessions whose identity is recorded)
                        let revoked = tls
                            .peer_certificates()
                            .and_then(|certs| certs.into_iter().next())
                            .and_then(|cert| {
                                corevpn_crypto::CertificateIdentity::from_der(&cert).ok()
                            })
                            .is_none_or(|id| server.revocation.is_identity_revoked(&id));
                        if revoked {
                            conn.closing = Some((Instant::now(), DisconnectReason::AuthFailure));
                            refusal = Some(format!(
                                "{} presented a certificate revoked during its handshake",
                                peer_addr
                            ));
                            pending_packets.extend(auth_failed_packets(
                                tls,
                                &mut conn.protocol,
                                Some(server_key_method(&server.config.security.cipher)),
                                "client certificate revoked",
                            ));
                            pending_packets.extend(conn.protocol.create_ack_packet());
                            packets_to_send = pending_packets;
                            break 'locked;
                        }
                        let mut key_exchange_done = false;
                        if conn.protocol.state() == ProtocolState::Rekeying {
                            // A renegotiation must authenticate the same
                            // client (its certificate was verified, and
                            // checked for revocation, by the new handshake).
                            // Compared by certificate name: after OAuth the
                            // username is the OAuth identity.
                            let identity = tls
                                .peer_certificates()
                                .and_then(|certs| certs.into_iter().next())
                                .and_then(|cert| {
                                    corevpn_crypto::CertificateIdentity::from_der(&cert).ok()
                                });
                            let same_client =
                                identity.as_ref().and_then(|id| id.common_name.as_ref())
                                    == conn
                                        .cert_identity
                                        .as_ref()
                                        .and_then(|id| id.common_name.as_ref());
                            if !same_client {
                                conn.closing =
                                    Some((Instant::now(), DisconnectReason::AuthFailure));
                                refusal = Some(format!(
                                    "{} renegotiated as a different client ({:?})",
                                    peer_addr,
                                    identity.and_then(|id| id.common_name)
                                ));
                                pending_packets.extend(auth_failed_packets(
                                    tls,
                                    &mut conn.protocol,
                                    Some(server_key_method(&server.config.security.cipher)),
                                    "client certificate changed",
                                ));
                                pending_packets.extend(conn.protocol.create_ack_packet());
                                packets_to_send = pending_packets;
                                break 'locked;
                            }
                            conn.cert_identity = identity;
                        }
                        if conn.protocol.state() == ProtocolState::TlsHandshake {
                            let tls_ver = tls.protocol_version().unwrap_or("unknown");
                            let tls_cs = tls.cipher_suite().unwrap_or("unknown");
                            let tls_kx = tls
                                .key_exchange_group()
                                .unwrap_or_else(|| "unknown".to_string());
                            info!(
                                "TLS handshake complete with {} (version={}, cipher={}, kx={})",
                                peer_addr, tls_ver, tls_cs, tls_kx
                            );
                            conn.protocol.set_state(ProtocolState::KeyExchange);
                            conn.auth_method = AuthMethod::Certificate;
                            // The verified client certificate is the identity;
                            // a username the client claims is not trusted.
                            conn.cert_identity = tls
                                .peer_certificates()
                                .and_then(|certs| certs.into_iter().next())
                                .and_then(|cert| {
                                    corevpn_crypto::CertificateIdentity::from_der(&cert).ok()
                                });
                            conn.username = conn
                                .cert_identity
                                .as_ref()
                                .and_then(|id| id.common_name.clone());
                        }

                        // Read client's key_method_v2 from TLS plaintext
                        // (with peer-info it can exceed 4 KB; nothing else
                        // follows it before our reply)
                        // All of it that is available: each read may also
                        // decrypt records held back by rustls's buffer limit
                        let mut buf = vec![0u8; 65536];
                        let mut read = Ok(0);
                        while let Ok(total) = read {
                            if total == buf.len() {
                                break;
                            }
                            match tls.read_plaintext(&mut buf[total..]) {
                                Ok(0) => break,
                                Ok(n) => read = Ok(total + n),
                                Err(e) => read = Err(e),
                            }
                        }
                        match read {
                            Err(e) => {
                                // Held-back TLS bytes failed to process:
                                // refuse like any TLS failure, sending
                                // rustls's alert
                                conn.closing =
                                    Some((Instant::now(), DisconnectReason::ProtocolError));
                                refusal = Some(format!(
                                    "TLS processing failed reading key_method_v2: {}",
                                    e
                                ));
                                while let Ok(Some(alert)) = tls.get_outgoing() {
                                    pending_packets
                                        .extend(conn.protocol.create_control_packets(alert)?);
                                }
                            }
                            Ok(0) => {
                                debug!(
                                    "TLS handshake complete but no key_method_v2 data yet from {}",
                                    peer_addr
                                );
                            }
                            Ok(n) => {
                                debug!("Received {} bytes of key_method_v2 from {}", n, peer_addr);

                                // Parse client's key_method_v2 (with any
                                // part of it read before)
                                let mut data = std::mem::take(&mut conn.partial_key_method);
                                data.extend_from_slice(&buf[..n]);
                                match corevpn_protocol::KeyMethodV2::parse_prefix(&data) {
                                    Err(corevpn_protocol::ProtocolError::PacketTooShort {
                                        ..
                                    }) if data.len() < buf.len() => {
                                        // The rest is in TLS records still to come
                                        debug!(
                                            "Waiting for the rest of key_method_v2 from {} ({} bytes so far)",
                                            peer_addr,
                                            data.len()
                                        );
                                        conn.partial_key_method = data;
                                    }
                                    Ok((client_km, used)) => {
                                        conn.awaiting_key_method = false;
                                        // Control messages read along with it
                                        // are handled with the ones after it
                                        conn.control_framing
                                            .pending
                                            .extend_from_slice(&data[used..]);
                                        debug!("Client options: {}", client_km.options);
                                        if let Some(ref pi) = client_km.peer_info {
                                            let summary: Vec<&str> = pi
                                                .lines()
                                                .filter(|l| {
                                                    l.starts_with("IV_VER=")
                                                        || l.starts_with("IV_PLAT=")
                                                })
                                                .collect();
                                            debug!(
                                                "Client peer_info summary: {}",
                                                summary.join(", ")
                                            );
                                        }
                                        if let Some(ref user) = client_km.username {
                                            if conn.username.as_deref() != Some(user.as_str()) {
                                                debug!(
                                                    "Ignoring username {:?} claimed by {}; certificate identity is {:?}",
                                                    user, peer_addr, conn.username
                                                );
                                            }
                                        }

                                        // Negotiate cipher via NCP (Negotiable Crypto Parameters)
                                        // Parse client's IV_CIPHERS from peer_info
                                        // Only 256-bit AEADs: 128-bit keys drop to 64-bit
                                        // security against Grover's algorithm.
                                        let server_cipher =
                                            server.config.security.cipher.to_uppercase();
                                        let client_ciphers: Vec<String> = client_km
                                            .peer_info
                                            .as_deref()
                                            .and_then(|pi| {
                                                pi.lines()
                                                    .find_map(|l| l.strip_prefix("IV_CIPHERS="))
                                            })
                                            .map(|list| {
                                                list.split(':')
                                                    .filter(|c| !c.is_empty())
                                                    .map(str::to_uppercase)
                                                    .collect()
                                            })
                                            .unwrap_or_default();
                                        let kept_cipher =
                                            if conn.protocol.state() == ProtocolState::Rekeying {
                                                conn.data_cipher.clone()
                                            } else {
                                                None
                                            };
                                        let negotiated_cipher = if let Some(cipher) = kept_cipher {
                                            cipher
                                        } else if client_ciphers.is_empty() {
                                            // No NCP list (legacy `cipher` option): use ours.
                                            server_cipher
                                        } else if client_ciphers.contains(&server_cipher) {
                                            // Ours, if the client offers it (as
                                            // OpenVPN servers prefer their own)
                                            server_cipher
                                        } else if let Some(c) = client_ciphers.iter().find(|c| {
                                            matches!(
                                                c.as_str(),
                                                "AES-256-GCM" | "CHACHA20-POLY1305"
                                            )
                                        }) {
                                            c.clone()
                                        } else {
                                            // Tell the client why (OpenVPN shows
                                            // AUTH_FAILED), ACK what it sent, and
                                            // stop processing this connection
                                            let reason = format!(
                                                "{} offered no 256-bit data cipher ({}); refusing",
                                                peer_addr,
                                                client_ciphers.join(":")
                                            );
                                            // OpenVPN reads the first plaintext as
                                            // key_method_v2, so send ours first, then
                                            // AUTH_FAILED (as a refused PUSH_REQUEST
                                            // would get), which makes clients stop
                                            // instead of reconnecting
                                            pending_packets.extend(auth_failed_packets(
                                                tls,
                                                &mut conn.protocol,
                                                Some(server_key_method(&server_cipher)),
                                                "no supported 256-bit data cipher",
                                            ));
                                            pending_packets
                                                .extend(conn.protocol.create_ack_packet());
                                            conn.closing = Some((
                                                Instant::now(),
                                                DisconnectReason::AuthFailure,
                                            ));
                                            refusal = Some(reason);
                                            packets_to_send = pending_packets;
                                            break 'locked;
                                        };
                                        debug!(
                                            "Negotiated cipher: {} for {}",
                                            negotiated_cipher, peer_addr
                                        );
                                        conn.data_cipher = Some(negotiated_cipher.clone());

                                        // Update the session's cipher suite to match the negotiated cipher
                                        let negotiated_suite =
                                            if negotiated_cipher.contains("CHACHA") {
                                                CipherSuite::ChaCha20Poly1305
                                            } else {
                                                CipherSuite::Aes256Gcm
                                            };
                                        conn.protocol.set_cipher_suite(negotiated_suite);

                                        // Generate server's key_method_v2
                                        // Note: server does NOT send pre_master (encode(true) skips it).
                                        // Only random1 and random2 are sent and used.
                                        let server_km = server_key_method(&negotiated_cipher);
                                        let (server_random1, server_random2) =
                                            (server_km.random1, server_km.random2);

                                        // Send server's key_method_v2 via TLS
                                        // is_server=true: omit pre_master from key source
                                        let km_bytes = server_km.encode(true);
                                        debug!(
                                            "Sending {} bytes of key_method_v2 to {}",
                                            km_bytes.len(),
                                            peer_addr
                                        );
                                        if let Err(e) = tls.write_plaintext(&km_bytes) {
                                            warn!(
                                                "Failed to send key_method_v2 to {}: {}",
                                                peer_addr, e
                                            );
                                        }

                                        // Flush TLS outgoing data
                                        while tls.wants_write() {
                                            if let Some(tls_out) =
                                                tls.get_outgoing().map_err(|e| {
                                                    anyhow::anyhow!("TLS outgoing failed: {}", e)
                                                })?
                                            {
                                                debug!(
                                                    "Sending {} bytes of key exchange TLS data to {}",
                                                    tls_out.len(),
                                                    peer_addr
                                                );
                                                let ctrl_packets = conn
                                                    .protocol
                                                    .create_control_packets(tls_out)?;
                                                pending_packets.extend(ctrl_packets);
                                            } else {
                                                break;
                                            }
                                        }

                                        // Derive data channel keys using the OpenVPN PRF (P_SHA256).
                                        //
                                        // This is the standard key derivation compatible with all OpenVPN
                                        // clients. EKM (RFC 5705) requires both sides to agree via
                                        // "key-derivation tls-ekm" in PUSH_REPLY, but not all clients
                                        // (e.g., NM openvpn-sso plugin) correctly re-derive after PUSH_REPLY.
                                        //
                                        // PRF flow:
                                        //   master_secret = PRF(pre_master, "OpenVPN master secret",
                                        //                       client_random1 || server_random1, 48)
                                        //   key_block     = PRF(master_secret, "OpenVPN key expansion",
                                        //                       client_random2 || server_random2, 256)
                                        {
                                            // Step 1: derive master secret
                                            let mut seed1 = Vec::with_capacity(64);
                                            seed1.extend_from_slice(&client_km.random1);
                                            seed1.extend_from_slice(&server_random1);
                                            let master_secret = corevpn_crypto::openvpn_prf(
                                                &client_km.pre_master,
                                                b"OpenVPN master secret",
                                                &seed1,
                                                48,
                                            )
                                            .map_err(|e| {
                                                anyhow::anyhow!("PRF master secret failed: {}", e)
                                            })?;

                                            // Step 2: expand into key block (256 bytes = key2 struct)
                                            // OpenVPN includes session IDs in the key expansion seed:
                                            //   seed = client_random2 || server_random2 || client_sid(8) || server_sid(8)
                                            // (see openvpn_PRF in ssl.c: client_sid and server_sid are appended)
                                            let client_sid = conn
                                                .protocol
                                                .remote_session_id()
                                                .copied()
                                                .unwrap_or([0u8; 8]);
                                            let server_sid = *conn.protocol.local_session_id();
                                            let mut seed2 = Vec::with_capacity(64 + 16);
                                            seed2.extend_from_slice(&client_km.random2);
                                            seed2.extend_from_slice(&server_random2);
                                            seed2.extend_from_slice(&client_sid);
                                            seed2.extend_from_slice(&server_sid);
                                            debug!(
                                                "PRF key expansion seed includes client_sid={:02x?} server_sid={:02x?}",
                                                &client_sid, &server_sid
                                            );
                                            let key_block = corevpn_crypto::openvpn_prf(
                                                &master_secret,
                                                b"OpenVPN key expansion",
                                                &seed2,
                                                256,
                                            )
                                            .map_err(|e| {
                                                anyhow::anyhow!("PRF key expansion failed: {}", e)
                                            })?;

                                            let km = corevpn_crypto::KeyMaterial::from_openvpn_key2_block(&key_block);

                                            conn.protocol.install_keys(&km, true);
                                            // An authentication event for the
                                            // initial key exchange only (a
                                            // renegotiation logs its own event)
                                            key_exchange_done =
                                                conn.protocol.state() != ProtocolState::Rekeying;
                                            info!(
                                                "Installed PRF data channel keys for {}",
                                                peer_addr
                                            );
                                        }

                                        if conn.protocol.state() == ProtocolState::Rekeying {
                                            // A renegotiation only replaces the
                                            // keys: no new address or PUSH_REPLY
                                            conn.protocol.set_state(ProtocolState::Established);
                                            info!(
                                                "Renegotiated data channel keys with {}",
                                                peer_addr
                                            );
                                            if server
                                                .config
                                                .logging
                                                .connection_events
                                                .renegotiations
                                            {
                                                log_events.push(
                                                    ConnectionEventBuilder::with_id(
                                                        conn.connection_id,
                                                    )
                                                    .renegotiation(peer_addr, true),
                                                );
                                            }
                                        } else {
                                            // Allocate VPN IP (once per connection,
                                            // or a repeated key exchange would leak
                                            // the first one) and build push reply
                                            let allocation = match conn.vpn_address {
                                                Some(addr) => Ok(addr),
                                                None => match (
                                                    server.address_pool.allocate(),
                                                    predecessor_address,
                                                ) {
                                                    (Err(_), Some(addr)) => {
                                                        conn.shares_predecessor_address = true;
                                                        Ok(addr)
                                                    }
                                                    (result, _) => result,
                                                },
                                            };
                                            match allocation {
                                                Ok(vpn_addr) => {
                                                    let client_ip = vpn_addr
                                                        .ipv4
                                                        .map(|ip| ip.to_string())
                                                        .unwrap_or_default();
                                                    let gateway_ip = server
                                                        .address_pool
                                                        .gateway_v4()
                                                        .map(|ip| ip.to_string())
                                                        .unwrap_or_else(|| "10.8.0.1".to_string());

                                                    // Compute subnet mask from config subnet (e.g., "10.8.0.0/24" -> "255.255.255.0")
                                                    let subnet_mask = server
                                                        .config
                                                        .network
                                                        .subnet
                                                        .parse::<ipnet::Ipv4Net>()
                                                        .map(|net| net.netmask().to_string())
                                                        .unwrap_or_else(|_| {
                                                            "255.255.255.0".to_string()
                                                        });

                                                    info!(
                                                        "Assigned VPN IP {} to {} (gateway: {}, mask: {})",
                                                        client_ip,
                                                        peer_addr,
                                                        gateway_ip,
                                                        subnet_mask
                                                    );

                                                    conn.vpn_address = Some(vpn_addr);

                                                    // For topology subnet, ifconfig needs (client_ip, subnet_mask) not (client_ip, gateway_ip)
                                                    let mut push_reply =
                                                        corevpn_protocol::PushReply {
                                                            ifconfig: Some((
                                                                client_ip.clone(),
                                                                subnet_mask,
                                                            )),
                                                            topology:
                                                                corevpn_protocol::Topology::Subnet,
                                                            ..Default::default()
                                                        };

                                                    // Add DNS from config
                                                    for dns in &server.config.network.dns {
                                                        push_reply.dns.push(dns.clone());
                                                    }

                                                    // Add redirect gateway if configured
                                                    push_reply.redirect_gateway =
                                                        server.config.network.redirect_gateway;
                                                    if server.config.network.redirect_gateway {
                                                        push_reply.route_gateway =
                                                            Some(gateway_ip.clone());
                                                    }

                                                    // Add push_routes from config
                                                    for route_cidr in
                                                        &server.config.network.push_routes
                                                    {
                                                        if let Some((network, netmask)) =
                                                            cidr_to_netmask(route_cidr)
                                                        {
                                                            push_reply.routes.push(
                                                                corevpn_protocol::PushRoute::new(
                                                                    &network, &netmask,
                                                                ),
                                                            );
                                                        } else {
                                                            warn!(
                                                                "Invalid push_route CIDR: {}",
                                                                route_cidr
                                                            );
                                                        }
                                                    }

                                                    push_reply.ping = KEEPALIVE_PING_SEC;
                                                    push_reply.ping_restart =
                                                        KEEPALIVE_PING_RESTART_SEC;

                                                    // Push renegotiation interval from config
                                                    push_reply.options.push(format!(
                                                        "reneg-sec {}",
                                                        server.config.security.reneg_sec
                                                    ));

                                                    // Push negotiated cipher for NCP
                                                    push_reply.options.push(format!(
                                                        "cipher {}",
                                                        negotiated_cipher
                                                    ));

                                                    let reply_str = push_reply.encode();

                                                    // Check if OAuth is enabled - defer PUSH_REPLY until auth completes
                                                    let oauth_enabled = server
                                                        .config
                                                        .oauth
                                                        .as_ref()
                                                        .map(|o| o.enabled)
                                                        .unwrap_or(false);

                                                    if oauth_enabled {
                                                        // Generate OAuth state token
                                                        let state_token = format!(
                                                            "{:032x}",
                                                            rand::random::<u128>()
                                                        );

                                                        // Store pending push reply and state
                                                        conn.pending_push_reply =
                                                            Some(reply_str.clone());
                                                        conn.oauth_state =
                                                            Some(state_token.clone());
                                                        conn.negotiated_cipher =
                                                            Some(negotiated_cipher.clone());

                                                        // Register in shared pending_oauths map
                                                        {
                                                            let mut pending =
                                                                server.pending_oauths.write();
                                                            pending.insert(
                                                                state_token.clone(),
                                                                PendingOAuth { peer_addr },
                                                            );
                                                        }

                                                        // Build OAuth URL
                                                        let oauth_base = build_oauth_base_url(
                                                            server.config.oauth.as_ref().unwrap(),
                                                            &server.config.server.public_host,
                                                        );
                                                        let auth_url = format!(
                                                            "{}/auth/start?state={}",
                                                            oauth_base, state_token
                                                        );

                                                        // Send AUTH_PENDING and WEB_AUTH as separate control channel messages.
                                                        // AUTH_PENDING extends the handshake timeout; the URL is delivered
                                                        // via INFO_PRE so standard clients (Tunnelblick, OpenVPN Connect)
                                                        // recognise it and open the browser.
                                                        // As long as the server waits:
                                                        // the rest of the setup window
                                                        let auth_pending = format!(
                                                            "AUTH_PENDING,timeout {}\0",
                                                            SETUP_WINDOW
                                                                .saturating_sub(
                                                                    conn.connected_at.elapsed()
                                                                )
                                                                .as_secs()
                                                        );
                                                        debug!(
                                                            "Sending AUTH_PENDING to {}",
                                                            peer_addr
                                                        );
                                                        if let Err(e) = tls.write_plaintext(
                                                            auth_pending.as_bytes(),
                                                        ) {
                                                            warn!(
                                                                "Failed to send AUTH_PENDING to {}: {}",
                                                                peer_addr, e
                                                            );
                                                        }

                                                        let web_auth = format!(
                                                            "INFO_PRE,WEB_AUTH::{}\0",
                                                            auth_url
                                                        );
                                                        debug!(
                                                            "Sending WEB_AUTH URL to {}: {}",
                                                            peer_addr, auth_url
                                                        );
                                                        if let Err(e) =
                                                            tls.write_plaintext(web_auth.as_bytes())
                                                        {
                                                            warn!(
                                                                "Failed to send WEB_AUTH to {}: {}",
                                                                peer_addr, e
                                                            );
                                                        }

                                                        // Flush TLS outgoing data for AUTH_PENDING + WEB_AUTH
                                                        while tls.wants_write() {
                                                            if let Some(tls_out) =
                                                                tls.get_outgoing().map_err(|e| {
                                                                    anyhow::anyhow!(
                                                                        "TLS outgoing failed: {}",
                                                                        e
                                                                    )
                                                                })?
                                                            {
                                                                let ctrl_packets = conn
                                                                    .protocol
                                                                    .create_control_packets(
                                                                        tls_out,
                                                                    )?;
                                                                pending_packets
                                                                    .extend(ctrl_packets);
                                                            } else {
                                                                break;
                                                            }
                                                        }

                                                        info!(
                                                            "Waiting for OAuth authentication from {} (state: {})",
                                                            peer_addr, state_token
                                                        );
                                                    } else {
                                                        // No OAuth - send PUSH_REPLY immediately
                                                        debug!(
                                                            "Sending PUSH_REPLY to {}",
                                                            peer_addr
                                                        );
                                                        let reply_bytes =
                                                            format!("{}\0", reply_str);
                                                        if let Err(e) = tls
                                                            .write_plaintext(reply_bytes.as_bytes())
                                                        {
                                                            warn!(
                                                                "Failed to send PUSH_REPLY to {}: {}",
                                                                peer_addr, e
                                                            );
                                                        }

                                                        // Store PUSH_REPLY so we can resend on PUSH_REQUEST
                                                        // (standard OpenVPN clients like Tunnelblick send
                                                        // PUSH_REQUEST and expect PUSH_REPLY in response)
                                                        conn.pending_push_reply = Some(reply_str);

                                                        // Flush TLS outgoing data for push reply
                                                        while tls.wants_write() {
                                                            if let Some(tls_out) =
                                                                tls.get_outgoing().map_err(|e| {
                                                                    anyhow::anyhow!(
                                                                        "TLS outgoing failed: {}",
                                                                        e
                                                                    )
                                                                })?
                                                            {
                                                                debug!(
                                                                    "Sending {} bytes of push reply TLS data to {}",
                                                                    tls_out.len(),
                                                                    peer_addr
                                                                );
                                                                let ctrl_packets = conn
                                                                    .protocol
                                                                    .create_control_packets(
                                                                        tls_out,
                                                                    )?;
                                                                pending_packets
                                                                    .extend(ctrl_packets);
                                                            } else {
                                                                break;
                                                            }
                                                        }

                                                        conn.protocol
                                                            .set_state(ProtocolState::Established);
                                                        info!(
                                                            "VPN session established with {} (IP: {})",
                                                            peer_addr, client_ip
                                                        );
                                                    }
                                                }
                                                Err(e) => {
                                                    // Tell the client (our
                                                    // key_method is sent) instead
                                                    // of leaving it waiting
                                                    warn!(
                                                        "Failed to allocate VPN IP for {}: {}",
                                                        peer_addr, e
                                                    );
                                                    pending_packets.extend(auth_failed_packets(
                                                        tls,
                                                        &mut conn.protocol,
                                                        None,
                                                        "no VPN address available",
                                                    ));
                                                    conn.closing = Some((
                                                        Instant::now(),
                                                        DisconnectReason::ProtocolError,
                                                    ));
                                                    // Refused: not a successful
                                                    // authentication
                                                    key_exchange_done = false;
                                                    refusal = Some(format!(
                                                        "no VPN address for {}: {}",
                                                        peer_addr, e
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        // The client's first plaintext must
                                        // be its key_method: refuse it
                                        warn!(
                                            "Failed to parse key_method_v2 from {}: {}",
                                            peer_addr, e
                                        );
                                        pending_packets.extend(auth_failed_packets(
                                            tls,
                                            &mut conn.protocol,
                                            Some(server_key_method(&server.config.security.cipher)),
                                            "invalid key_method",
                                        ));
                                        conn.closing =
                                            Some((Instant::now(), DisconnectReason::ProtocolError));
                                        refusal = Some(format!("invalid key_method_v2: {}", e));
                                    }
                                }
                            }
                        }

                        // Log successful authentication (once per key
                        // exchange) if configured
                        if key_exchange_done && server.config.logging.connection_events.auth_events
                        {
                            log_events.push(
                                ConnectionEventBuilder::with_id(conn.connection_id).authentication(
                                    peer_addr,
                                    conn.username.clone(),
                                    conn.auth_method.clone(),
                                    crate::connection_log::AuthResult::Success,
                                ),
                            );
                        }
                    }

                    // Handle post-handshake plaintext (PUSH_REQUEST, etc.):
                    // read all of it (also during an OAuth wait, so it cannot
                    // pile up) and handle each NUL-terminated message
                    if tls.is_handshake_complete() && !conn.awaiting_key_method {
                        let mut plaintext = Vec::new();
                        let mut buf = vec![0u8; 4096];
                        loop {
                            match tls.read_plaintext(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => plaintext.extend_from_slice(&buf[..n]),
                                Err(e) => {
                                    // Held-back TLS bytes failed to process:
                                    // refuse like any TLS failure, sending
                                    // this batch's ACKs and rustls's alert
                                    conn.closing =
                                        Some((Instant::now(), DisconnectReason::ProtocolError));
                                    refusal = Some(format!("TLS processing failed: {}", e));
                                    while let Ok(Some(alert)) = tls.get_outgoing() {
                                        pending_packets
                                            .extend(conn.protocol.create_control_packets(alert)?);
                                    }
                                    break;
                                }
                            }
                        }
                        // Complete (NUL-terminated) messages only: a tail
                        // waits for the rest of its message
                        let plaintext = conn.control_framing.complete(&plaintext, peer_addr);
                        let mut push_requested = false;
                        for message in plaintext.split(|&b| b == 0) {
                            let msg = String::from_utf8_lossy(message);
                            let msg = msg.trim();
                            if msg.is_empty() {
                                continue;
                            }
                            debug!("Post-handshake plaintext from {}: {:?}", peer_addr, msg);
                            // Standard OpenVPN clients send PUSH_REQUEST and
                            // repeat it until they get a PUSH_REPLY
                            if msg == "PUSH_REQUEST" {
                                push_requested = true;
                            }
                        }

                        if push_requested
                            && refusal.is_none()
                            && conn.protocol.state() == ProtocolState::Established
                        {
                            if let Some(ref reply_str) = conn.pending_push_reply {
                                debug!(
                                    "Responding to PUSH_REQUEST from {} with stored PUSH_REPLY",
                                    peer_addr
                                );
                                let reply_bytes = format!("{}\0", reply_str);
                                if let Err(e) = tls.write_plaintext(reply_bytes.as_bytes()) {
                                    warn!("Failed to send PUSH_REPLY to {}: {}", peer_addr, e);
                                } else {
                                    while let Some(tls_out) = tls.get_outgoing().map_err(|e| {
                                        anyhow::anyhow!("TLS outgoing failed: {}", e)
                                    })? {
                                        pending_packets
                                            .extend(conn.protocol.create_control_packets(tls_out)?);
                                    }
                                    info!(
                                        "Sent PUSH_REPLY in response to PUSH_REQUEST from {}",
                                        peer_addr
                                    );
                                }
                            } else {
                                warn!(
                                    "Received PUSH_REQUEST from {} but no PUSH_REPLY available",
                                    peer_addr
                                );
                            }
                        } else if push_requested {
                            // During an OAuth login: the reply is sent when
                            // the login completes
                            debug!(
                                "PUSH_REQUEST from {} before authentication completed",
                                peer_addr
                            );
                        }
                    }
                } else {
                    warn!(
                        "Received TLS data from {} but no TLS handler configured",
                        peer_addr
                    );
                }
            }
            ProcessedPacket::HardReset { session_id: _ } => {
                debug!("Late hard reset from {}", peer_addr);
            }
            ProcessedPacket::SoftReset => {
                info!("Key renegotiation from {}", peer_addr);
                // A new TLS session for the new key (the client
                // authenticates again); answer with our soft reset
                if let Some(ref tls_config) = server.tls_config {
                    conn.tls = Some(
                        TlsHandler::new(tls_config.clone())
                            .map_err(|e| anyhow::anyhow!("TLS init failed: {}", e))?,
                    );
                }
                conn.awaiting_key_method = true;
                // Nothing of the old TLS session carries over
                conn.control_framing = ControlFraming::default();
                conn.partial_key_method.clear();
                conn.unconfirmed_tls.clear();
                pending_packets.push(conn.protocol.create_soft_reset_response()?);
            }
            ProcessedPacket::None => {
                // ACK or no action needed
            }
            _ => {}
        }

        // TLS data that now fits in the send window (incoming ACKs free
        // room; a post-quantum handshake flight spans several windows).
        // These carry any pending ACKs.
        pending_packets.extend(conn.protocol.take_queued_control_packets()?);

        // Collect ACKs
        if conn.protocol.should_send_ack() {
            if let Some(ack) = conn.protocol.create_ack_packet() {
                pending_packets.push(ack);
            }
        }

        // Collect retransmits
        for retransmit in conn.protocol.get_retransmits() {
            pending_packets.push(retransmit);
        }

        packets_to_send = pending_packets;
    } // Lock released here

    // Log any events
    for event in log_events {
        server.log_event(event).await;
    }

    // Now send all collected packets without holding the lock. A failed
    // send is logged, not returned: promotion and refusal reporting below
    // must still run (the packets are retransmitted)
    for packet in packets_to_send {
        if let Err(e) = socket.send_to(&packet, peer_addr).await {
            debug!("Control send to {} failed: {}", peer_addr, e);
        }
    }

    promote_successor(server, peer_addr, candidate).await;

    if let Some(error) = refusal {
        // The session stays (marked closing) until the refusal is delivered;
        // the control timer removes it, at the latest after REFUSAL_LINGER
        anyhow::bail!(error);
    }

    Ok(())
}

async fn handle_data_packet(
    server: &VpnServer,
    socket: &UdpSocket,
    peer_addr: SocketAddr,
    data: &[u8],
    tun_write_tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    // Process data inside lock scope, collect results for async operations outside
    let (tun_data, response_packets) = {
        let mut connections = server.connections.write();
        let conn = match connections.get_mut(&peer_addr) {
            Some(c) => c,
            None => {
                debug!("No session for data packet from {}", peer_addr);
                return Ok(());
            }
        };

        // Only process data if established
        // (Renegotiation keeps the current key working; a refused session
        // carries no more data)
        if !conn.protocol.carries_data() || conn.closing.is_some() {
            debug!("Data packet before established from {}", peer_addr);
            return Ok(());
        }

        // Debug: hex dump first data packets
        if conn.stats.packets_rx <= 5 {
            let hex: String = data
                .iter()
                .take(64)
                .map(|b| format!("{:02x}", b))
                .collect::<Vec<_>>()
                .join(" ");
            trace!(
                "Data packet #{} from {} ({} bytes): {}{}",
                conn.stats.packets_rx,
                peer_addr,
                data.len(),
                hex,
                if data.len() > 64 { "..." } else { "" }
            );
            // Log opcode parsing
            if !data.is_empty() {
                let opcode_byte = data[0];
                trace!(
                    "  opcode_byte=0x{:02x} (opcode={}, key_id={})",
                    opcode_byte,
                    opcode_byte >> 3,
                    opcode_byte & 0x07
                );
            }
        }

        // Process data packet (decrypt)
        let result = conn.protocol.process_packet(data)?;
        // Only authenticated data keeps the session alive and counts as
        // traffic (forged packets must not stop it from going stale or
        // inflate its statistics)
        conn.touch();
        conn.add_bytes_rx(data.len() as u64);

        let mut tun_data: Option<Vec<u8>> = None;
        let mut response_packets: Vec<Bytes> = Vec::new();

        if let ProcessedPacket::Data(ip_packet) = result {
            if corevpn_protocol::is_keepalive_ping(&ip_packet) {
                // OpenVPN keepalive ping - respond with ping back
                trace!("Received keepalive ping from {}, responding", peer_addr);
                match conn.protocol.encrypt_data(&OPENVPN_PING_PAYLOAD) {
                    Ok(encrypted) => {
                        conn.add_bytes_tx(encrypted.len() as u64);
                        response_packets.push(encrypted);
                    }
                    Err(e) => {
                        warn!("Failed to encrypt ping response for {}: {}", peer_addr, e);
                    }
                }
            } else if ip_packet.len() >= 20
                && !source_is_client_address(&ip_packet, conn.vpn_address.as_ref())
            {
                // A client may only send from its own VPN address: anything
                // else would let it pose as another client
                debug!(
                    "Dropping tunnel packet from {} with a source address not assigned to it",
                    peer_addr
                );
            } else if ip_packet.len() >= 20 {
                // Real IP packet - forward to TUN device
                trace!(
                    "Received {} bytes of tunnel data from {}",
                    ip_packet.len(),
                    peer_addr
                );
                tun_data = Some(ip_packet.to_vec());
            } else {
                debug!(
                    "Short data packet ({} bytes) from {}, ignoring",
                    ip_packet.len(),
                    peer_addr
                );
            }
        }

        (tun_data, response_packets)
    }; // Connection lock released here

    // Send response packets (ping responses) via UDP - no lock held
    for packet in response_packets {
        if let Err(e) = socket.send_to(&packet, peer_addr).await {
            warn!("Failed to send data packet to {}: {}", peer_addr, e);
        }
    }

    // Write decrypted IP data to TUN device - no lock held
    if let Some(ip_data) = tun_data {
        if let Err(e) = tun_write_tx.try_send(ip_data) {
            warn!("Failed to send to TUN (channel full or closed): {}", e);
        }
    }

    Ok(())
}

/// Handle an IP packet read from the TUN device (route to appropriate client)
async fn handle_tun_packet(server: &VpnServer, socket: &UdpSocket, ip_packet: &[u8]) -> Result<()> {
    // Extract destination IPv4 address from IP header (bytes 16..20)
    if ip_packet.len() < 20 {
        return Ok(());
    }

    // Check IP version (first nibble)
    let version = ip_packet[0] >> 4;
    if version != 4 {
        trace!("Non-IPv4 packet from TUN (version={}), ignoring", version);
        return Ok(());
    }

    let dest_ip = Ipv4Addr::new(ip_packet[16], ip_packet[17], ip_packet[18], ip_packet[19]);

    // Find the connection with this VPN IP and encrypt the packet
    let (peer_addr, encrypted) = {
        let mut connections = server.connections.write();
        let conn = connections.values_mut().find(|c| {
            c.vpn_address.and_then(|a| a.ipv4) == Some(dest_ip)
                && c.protocol.carries_data()
                && c.closing.is_none()
        });

        match conn {
            Some(conn) => match conn.protocol.encrypt_data(ip_packet) {
                Ok(encrypted) => {
                    conn.add_bytes_tx(encrypted.len() as u64);
                    (conn.peer_addr, encrypted)
                }
                Err(e) => {
                    debug!("Failed to encrypt packet for {}: {}", dest_ip, e);
                    return Ok(());
                }
            },
            None => {
                trace!("No client with VPN IP {}, dropping TUN packet", dest_ip);
                return Ok(());
            }
        }
    }; // Lock released

    // Send encrypted packet to client via UDP
    if let Err(e) = socket.send_to(&encrypted, peer_addr).await {
        warn!("Failed to send encrypted data to {}: {}", peer_addr, e);
    }

    Ok(())
}

/// Send keepalive pings to all established connections
async fn send_keepalive_pings(server: &VpnServer, socket: &UdpSocket) {
    // Collect ping packets while holding lock (sync encrypt operation)
    let ping_packets: Vec<(SocketAddr, Bytes)> = {
        let mut connections = server.connections.write();
        connections
            .values_mut()
            .filter(|c| c.protocol.carries_data() && c.closing.is_none())
            .filter_map(
                |conn| match conn.protocol.encrypt_data(&OPENVPN_PING_PAYLOAD) {
                    Ok(encrypted) => {
                        conn.add_bytes_tx(encrypted.len() as u64);
                        Some((conn.peer_addr, encrypted))
                    }
                    Err(e) => {
                        debug!("Failed to encrypt keepalive for {}: {}", conn.peer_addr, e);
                        None
                    }
                },
            )
            .collect()
    }; // Lock released

    // Send all pings without holding lock
    for (addr, packet) in ping_packets {
        if let Err(e) = socket.send_to(&packet, addr).await {
            debug!("Failed to send keepalive to {}: {}", addr, e);
        }
    }
}

/// Detect the default network interface from the routing table
/// Convert a CIDR notation (e.g., "10.2.0.0/16") to (network, netmask) pair
fn cidr_to_netmask(cidr: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = cidr.split('/').collect();
    if parts.len() != 2 {
        return None;
    }
    let network = parts[0];
    let prefix_len: u32 = parts[1].parse().ok()?;
    if prefix_len > 32 {
        return None;
    }
    let mask = if prefix_len == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix_len)
    };
    let netmask = format!(
        "{}.{}.{}.{}",
        (mask >> 24) & 0xFF,
        (mask >> 16) & 0xFF,
        (mask >> 8) & 0xFF,
        mask & 0xFF
    );
    Some((network.to_string(), netmask))
}

fn get_default_interface() -> Option<String> {
    if let Ok(content) = std::fs::read_to_string("/proc/net/route") {
        for line in content.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // Default route has destination 00000000
            if fields.len() >= 2 && fields[1] == "00000000" {
                return Some(fields[0].to_string());
            }
        }
    }
    None
}

/// Statistics for the server
#[allow(dead_code)] // Constructed once a stats endpoint is wired up.
#[derive(Debug, Clone, Default)]
pub struct ServerStats {
    /// Total connections received
    pub connections: u64,
    /// Active sessions
    pub active_sessions: u64,
    /// Bytes received
    pub bytes_rx: u64,
    /// Bytes sent
    pub bytes_tx: u64,
    /// Packets received
    pub packets_rx: u64,
    /// Packets sent
    pub packets_tx: u64,
}

#[allow(dead_code)] // Constructor retained until a stats endpoint consumes it.
impl ServerStats {
    /// Get current stats from server
    pub fn from_server(server: &VpnServer) -> Self {
        let connections = server.connections.read();
        let active = connections
            .values()
            .filter(|c| c.protocol.carries_data())
            .count();

        Self {
            connections: connections.len() as u64,
            active_sessions: active as u64,
            ..Default::default()
        }
    }
}

/// The soft limit to set: the current one, `soft`, raised toward `target`,
/// never above the hard limit `hard` (which a server without root cannot
/// raise: more would fail as EINVAL) and never lowered (a lower process
/// limit could starve a uid other processes share of threads)
fn raised_soft_limit(soft: u64, hard: u64, target: u64) -> u64 {
    soft.max(target.min(hard))
}

/// Raise the server's file and process limits where it can: a limit the
/// system still refuses is warned of, never a failure to start
fn set_resource_limits() -> Result<()> {
    use nix::sys::resource::{Resource, getrlimit, setrlimit};

    // (file descriptors, up to 65536; on macOS up to its OPEN_MAX, 10240,
    // above which it refuses even an unlimited hard limit's soft one)
    let nofile_target = if cfg!(target_os = "macos") {
        10240
    } else {
        65536
    };
    match getrlimit(Resource::RLIMIT_NOFILE) {
        Ok((soft, hard)) => {
            let wanted = raised_soft_limit(soft, hard, nofile_target);
            if wanted == soft {
                debug!("Kept RLIMIT_NOFILE at {soft}");
            } else {
                match setrlimit(Resource::RLIMIT_NOFILE, wanted, hard) {
                    Ok(()) => info!("Raised RLIMIT_NOFILE from {soft} to {wanted}"),
                    Err(e) => warn!("Could not raise RLIMIT_NOFILE to {wanted} (kept {soft}): {e}"),
                }
            }
        }
        Err(e) => warn!("Could not read RLIMIT_NOFILE (kept as it is): {e}"),
    }

    // (processes, Linux only: at least 256 where the hard limit allows,
    // never lowered, as Linux counts it across every process of the uid,
    // which other processes or containers may share)
    #[cfg(target_os = "linux")]
    {
        match getrlimit(Resource::RLIMIT_NPROC) {
            Ok((soft, hard)) => {
                let wanted = raised_soft_limit(soft, hard, 256);
                if wanted == soft {
                    debug!("Kept RLIMIT_NPROC at {soft}");
                } else {
                    match setrlimit(Resource::RLIMIT_NPROC, wanted, hard) {
                        Ok(()) => info!("Raised RLIMIT_NPROC from {soft} to {wanted}"),
                        Err(e) => {
                            warn!("Could not raise RLIMIT_NPROC to {wanted} (kept {soft}): {e}")
                        }
                    }
                }
            }
            Err(e) => warn!("Could not read RLIMIT_NPROC (kept as it is): {e}"),
        }
    }

    Ok(())
}

/// Warn if this process can read the CA's private key: the VPN server
/// never needs it, and a server that can read it could issue client
/// certificates if compromised. Returns whether it is readable.
fn warn_if_ca_key_readable(ca_key: &Path) -> bool {
    let readable = readable_regular_file(ca_key);
    if readable {
        warn!(
            "The VPN server can read the CA private key {}: only issuing (the web UI, \
             `corevpn-server client`) needs it. Move it out of the server's reach and \
             point security.ca_key (or COREVPN_CA_KEY) at it: a directory only the web \
             UI's user can open (the packages use /var/lib/corevpn-ca).",
            ca_key.display()
        );
    }
    readable
}

/// Warns if the server can read `path`, a staged or backup copy of a CA key
/// an interrupted `setup` left: to be removed, never used as the key (it
/// may not match ca.crt)
fn warn_if_leftover_readable(path: &Path) -> bool {
    let readable = readable_regular_file(path);
    if readable {
        warn!(
            "The VPN server can read {}, a copy of a CA private key an interrupted \
             `setup` left (staged or backed up): remove it (keep it elsewhere only if \
             you still need that CA). Never point security.ca_key at it: it may not \
             match ca.crt.",
            path.display()
        );
    }
    readable
}

/// Warns if the server can read `path`, a CA key file in its data
/// directory that the config does not use (it names `in_use`)
fn warn_if_unused_key_readable(path: &Path, in_use: &Path) -> bool {
    let readable = readable_regular_file(path);
    if readable {
        warn!(
            "The VPN server can read {}, a CA key file the config does not use (its CA \
             key is {}): remove it, or keep it out of the server's reach if you still \
             need that CA. Never point security.ca_key at it unless it is the key that \
             matches ca.crt.",
            path.display(),
            in_use.display()
        );
    }
    readable
}

/// Whether `path` opens as a regular file (on Linux a directory opens too;
/// non-blocking, so a FIFO at the path cannot hang startup)
fn readable_regular_file(path: &Path) -> bool {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOCTTY);
    }
    options
        .open(path)
        .and_then(|f| f.metadata())
        .is_ok_and(|m| m.is_file())
}

/// The service group's id (`corevpn`), if the system has one
pub(crate) fn service_group() -> Option<u32> {
    nix::unistd::Group::from_name("corevpn")
        .ok()
        .flatten()
        .map(|g| g.gid.as_raw())
}

/// The temporary files staging `<key>.new` may leave beside `key`
/// (`.<name>.new.<pid>.<nonce>.tmp`), if any
fn staged_temporaries(key: &Path) -> Vec<PathBuf> {
    let (Some(dir), Some(name)) = (key.parent(), key.file_name()) else {
        return Vec::new();
    };
    // (as write_file_atomically names it: at most the first 100 bytes of
    // the staged file's name)
    let staged = format!("{}.new", name.to_string_lossy());
    let mut short = staged.len().min(100);
    while !staged.is_char_boundary(short) {
        short -= 1;
    }
    let prefix = format!(".{}.", &staged[..short]);
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .map(|n| n.to_string_lossy())
                .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(".tmp"))
        })
        .collect()
}

/// Make the tls-auth key readable by its group when that is the service
/// group (`corevpn`, which the packaged web UI's own user is in: it puts the
/// key in client configs); every client holds this key anyway. Any other
/// group (e.g. `users` on a source install) is not given it. Only a regular
/// file this process owns (or any, as root: `setup`) is changed, through its
/// descriptor (no symlink is followed); others (e.g. a read-only Kubernetes
/// Secret) are left alone. Returns whether the key is now group-readable.
#[cfg(unix)]
pub(crate) fn share_ta_key(ta_key: &Path, service_group: Option<u32>) -> bool {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_NOCTTY)
        .open(ta_key)
    {
        Ok(file) => file,
        Err(e) => {
            debug!("Not sharing {}: {}", ta_key.display(), e);
            return false;
        }
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    use std::os::unix::fs::MetadataExt;
    let mode = meta.permissions().mode() & 0o7777;
    if !meta.file_type().is_file() {
        return false;
    }
    // (group-readable counts only for the service group)
    if Some(meta.gid()) != service_group {
        debug!("Not sharing {}: its group is not corevpn", ta_key.display());
        return false;
    }
    if mode & 0o040 != 0 {
        return true;
    }
    let me = nix::unistd::geteuid();
    // (root changes only the data directory owner's own file, with one
    // link: never one that user could have hard-linked there from elsewhere)
    let owner = if me.is_root() {
        ta_key
            .parent()
            .and_then(|dir| std::fs::metadata(dir).ok())
            .map(|dir| dir.uid())
    } else {
        Some(me.as_raw())
    };
    if Some(meta.uid()) != owner || meta.nlink() != 1 {
        debug!(
            "Not sharing {}: not the service's own file",
            ta_key.display()
        );
        return false;
    }
    match file.set_permissions(std::fs::Permissions::from_mode(mode | 0o040)) {
        Ok(()) => true,
        // (a read-only mount, e.g. ghost mode's, with no web UI to share it
        // with: nothing to warn about)
        Err(e) if e.raw_os_error() == Some(nix::libc::EROFS) => {
            debug!("Not sharing {}: read-only filesystem", ta_key.display());
            false
        }
        Err(e) => {
            warn!(
                "Could not make {} readable by its group (the web UI cannot put it in \
                 client configs): {}",
                ta_key.display(),
                e
            );
            false
        }
    }
}

#[cfg(not(unix))]
pub(crate) fn share_ta_key(_ta_key: &Path, _service_group: Option<u32>) -> bool {
    false
}

/// Drop privileges after binding privileged ports
fn drop_privileges(config: &ServerConfig) -> Result<()> {
    use nix::unistd::{Gid, Uid, getuid, setgid, setuid};
    use std::os::unix::fs::MetadataExt;

    // Only drop if running as root
    if !getuid().is_root() {
        return Ok(());
    }

    // Unless COREVPN_USER/COREVPN_GROUP say otherwise, take the non-root
    // owner and group of the data directory (e.g. `corevpn` in the Docker
    // image, or a Kubernetes fsGroup on a root-owned volume); "nobody" where
    // they are root's. Only the data directory: other configured paths (the
    // revocation list's, which every user can read) may belong to unrelated
    // users, who could then attach to the server.
    let data_dir = std::fs::metadata(&config.server.data_dir).ok();
    let owner_uid = data_dir.as_ref().map(|m| m.uid()).filter(|&uid| uid != 0);
    let owner_gid = data_dir.as_ref().map(|m| m.gid()).filter(|&gid| gid != 0);

    let target_uid = std::env::var("COREVPN_USER")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .map(Uid::from_raw)
        .or_else(|| owner_uid.map(Uid::from_raw))
        .or_else(|| {
            // Try to resolve "nobody" user
            nix::unistd::User::from_name("nobody")
                .ok()
                .flatten()
                .map(|u| u.uid)
        });

    let target_gid = std::env::var("COREVPN_GROUP")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .map(Gid::from_raw)
        .or_else(|| owner_gid.map(Gid::from_raw))
        .or_else(|| {
            // Try to resolve "nobody" group
            nix::unistd::Group::from_name("nobody")
                .ok()
                .flatten()
                .map(|g| g.gid)
        });

    if let (Some(uid), Some(gid)) = (target_uid, target_gid) {
        // Drop root's supplementary groups (e.g. 0, disk, adm), then set
        // the group, then the user
        #[cfg(not(target_vendor = "apple"))]
        nix::unistd::setgroups(&[gid])?;
        // nix has no setgroups on Apple platforms
        #[cfg(target_vendor = "apple")]
        {
            let raw = gid.as_raw();
            // SAFETY: one valid gid_t, as the count says
            if unsafe { nix::libc::setgroups(1, &raw) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        setgid(gid)?;
        setuid(uid)?;
        info!("Dropped privileges to UID {} GID {}", uid, gid);
    } else {
        warn!("Could not drop privileges: target user/group not found");
    }

    Ok(())
}

// ============================================================================
// OAuth HTTP Server
// ============================================================================

/// State shared between OAuth HTTP routes
#[derive(Clone)]
struct OAuthState {
    config: corevpn_config::server::OAuthSettings,
    pending_oauths: PendingOAuthMap,
    auth_completed_tx: tokio::sync::mpsc::Sender<AuthCompleted>,
    /// Base URL for OAuth callbacks (e.g. `https://vpn.example.com:9000`)
    oauth_base_url: String,
}

/// At most 200 bytes of `text` (cut at a character boundary) for a log line
fn truncate_for_log(text: &str) -> String {
    if text.len() <= 200 {
        return text.to_string();
    }
    let mut end = 200;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

/// Truncate and redact an OAuth error response body for safe logging.
/// Limits output to 200 bytes and replaces values of fields containing
/// "token" or "secret" with `[REDACTED]`.
fn redact_oauth_error(body: &str) -> String {
    // Try to parse as JSON and redact sensitive fields
    if let Ok(mut value) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(obj) = value.as_object_mut() {
            let keys: Vec<String> = obj.keys().cloned().collect();
            for key in keys {
                let lower = key.to_lowercase();
                if lower.contains("token") || lower.contains("secret") {
                    obj.insert(key, serde_json::Value::String("[REDACTED]".to_string()));
                }
            }
        }
        truncate_for_log(&value.to_string())
    } else {
        // Not JSON — just truncate
        truncate_for_log(body)
    }
}

/// Build the OAuth base URL from config.
///
/// If `external_url` is set in the OAuth config, use it directly (stripping
/// any trailing slash).  Otherwise construct from the server's public_host
/// and the configured oauth_port, always using HTTPS (required by Google
/// and most other OAuth providers for non-localhost redirect URIs).
fn build_oauth_base_url(
    oauth_config: &corevpn_config::server::OAuthSettings,
    public_host: &str,
) -> String {
    if let Some(ref ext) = oauth_config.external_url {
        ext.trim_end_matches('/').to_string()
    } else {
        let port = oauth_config.oauth_port;
        if port == 443 {
            format!("https://{}", public_host)
        } else {
            format!("https://{}:{}", public_host, port)
        }
    }
}

/// Handle OAuth authentication completion - send deferred PUSH_REPLY
async fn handle_auth_completed(
    server: &VpnServer,
    socket: &UdpSocket,
    auth: AuthCompleted,
) -> Result<()> {
    // Find connection by OAuth state token
    let peer_addr = {
        let pending = server.pending_oauths.read();
        pending.get(&auth.state).map(|p| p.peer_addr)
    };

    let peer_addr = match peer_addr {
        Some(addr) => addr,
        None => {
            warn!(
                "OAuth completed but no pending auth found for state: {}",
                auth.state
            );
            return Ok(());
        }
    };

    // Mutate the connection under the lock and collect outgoing packets, then
    // release the guard before awaiting the UDP sends (no sync lock across .await).
    let packets = {
        let mut connections = server.connections.write();

        // Only the session that started this OAuth flow: the one at this
        // address may have been replaced (e.g. by a restarted client)
        let conn = match connections.get_mut(&peer_addr) {
            Some(c)
                if c.oauth_state.as_deref() == Some(auth.state.as_str()) && c.closing.is_none() =>
            {
                c
            }
            _ => {
                warn!("OAuth completed but its session is gone for {}", peer_addr);
                // Lock order: `connections` before `pending_oauths`
                server.pending_oauths.write().remove(&auth.state);
                return Ok(());
            }
        };

        // Taken (with the pending entry) only once the reply is committed
        // to TLS below, so a failure before that leaves it to retry
        let push_reply_str = match conn.pending_push_reply.clone() {
            Some(s) => s,
            None => {
                warn!(
                    "OAuth completed but no pending push reply for {}",
                    peer_addr
                );
                return Ok(());
            }
        };

        // Send PUSH_REPLY through TLS
        let tls = match conn.tls.as_mut() {
            Some(t) => t,
            None => {
                warn!("OAuth completed but no TLS handler for {}", peer_addr);
                return Ok(());
            }
        };

        debug!("Sending deferred PUSH_REPLY to {}", peer_addr);
        let reply_bytes = format!("{}\0", push_reply_str);
        if let Err(e) = tls.write_plaintext(reply_bytes.as_bytes()) {
            warn!("Failed to send PUSH_REPLY to {}: {}", peer_addr, e);
            return Ok(());
        }

        // The reply is committed: the flow is complete. The reply is kept
        // to answer a repeated PUSH_REQUEST (as for certificate-only
        // logins); clearing the state makes a repeated completion a no-op.
        conn.oauth_state = None;
        // The session was silent during the login (exempt from idle
        // cleanup until now): its idle time starts afresh
        conn.last_activity = Instant::now();
        server.pending_oauths.write().remove(&auth.state);
        conn.username = Some(auth.email.clone());
        conn.auth_method = AuthMethod::OAuth2;

        // Flush TLS outgoing data. If that fails the reply is lost, so the
        // session is ended (the client reconnects) rather than left waiting
        let mut packets = Vec::new();
        let mut failure = None;
        while tls.wants_write() {
            match tls.get_outgoing() {
                Ok(Some(tls_out)) => match conn.protocol.create_control_packets(tls_out) {
                    Ok(ctrl_packets) => packets.extend(ctrl_packets),
                    Err(e) => {
                        failure = Some(e.to_string());
                        break;
                    }
                },
                Ok(None) => break,
                Err(e) => {
                    failure = Some(e.to_string());
                    break;
                }
            }
        }
        if let Some(e) = failure {
            warn!(
                "Failed to queue PUSH_REPLY for {}: {}; ending the session",
                peer_addr, e
            );
            conn.closing = Some((Instant::now(), DisconnectReason::ProtocolError));
            return Ok(());
        }

        conn.protocol.set_state(ProtocolState::Established);
        let client_ip = conn
            .vpn_address
            .and_then(|a| a.ipv4)
            .map(|ip| ip.to_string())
            .unwrap_or_default();
        info!(
            "VPN session established with {} (user: {}, IP: {})",
            peer_addr, auth.email, client_ip
        );

        packets
    };

    // Send all control packets (lock released). A failed send is only
    // logged: the login is committed, and the packets are retransmitted
    for packet in packets {
        if let Err(e) = socket.send_to(&packet, peer_addr).await {
            debug!("Control send to {} failed: {}", peer_addr, e);
        }
    }

    Ok(())
}

/// Bind the OAuth HTTPS listener and load its certificate (before the
/// server drops root: the port may be privileged, the key root-only)
async fn bind_oauth_server(
    listen_port: u16,
    data_dir: &Path,
) -> Result<(tokio::net::TcpListener, tokio_rustls::TlsAcceptor)> {
    let bind_addr = format!("0.0.0.0:{}", listen_port);
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;

    // Load TLS certificate and key for OAuth HTTPS (e.g. Let's Encrypt)
    let cert_pem = std::fs::read_to_string(data_dir.join("oauth.crt"))
        .map_err(|e| anyhow::anyhow!("Failed to read oauth.crt for OAuth HTTPS: {}", e))?;
    let key_pem = std::fs::read_to_string(data_dir.join("oauth.key"))
        .map_err(|e| anyhow::anyhow!("Failed to read oauth.key for OAuth HTTPS: {}", e))?;

    let certs = load_certs_from_pem(&cert_pem)?;
    let key = load_key_from_pem(&key_pem)?;

    // Same PQ-only provider as the VPN; browsers need X25519MLKEM768
    // support (Chrome 131+, Firefox 132+, Safari 26+).
    let tls_config = corevpn_protocol::pq_server_config_builder()?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| anyhow::anyhow!("Failed to build TLS config for OAuth: {}", e))?;
    info!("OAuth HTTPS server listening on {}", bind_addr);
    Ok((
        listener,
        tokio_rustls::TlsAcceptor::from(Arc::new(tls_config)),
    ))
}

/// Run the OAuth HTTPS server for handling SSO callbacks, over TLS with
/// `oauth.crt`/`oauth.key` from the data directory, since identity
/// providers require HTTPS redirect URIs.
async fn run_oauth_server(
    oauth_config: corevpn_config::server::OAuthSettings,
    pending_oauths: PendingOAuthMap,
    auth_completed_tx: tokio::sync::mpsc::Sender<AuthCompleted>,
    oauth_base_url: String,
    listener: tokio::net::TcpListener,
    tls_acceptor: tokio_rustls::TlsAcceptor,
) -> Result<()> {
    use axum::{Router, routing::get};

    let state = OAuthState {
        config: oauth_config,
        pending_oauths,
        auth_completed_tx,
        oauth_base_url,
    };

    let app = Router::new()
        .route("/auth/start", get(oauth_start))
        .route("/auth/callback", get(oauth_callback))
        .route("/auth/complete", axum::routing::post(oauth_complete))
        .with_state(state);

    loop {
        let (tcp_stream, addr) = listener.accept().await?;
        let tls_acceptor = tls_acceptor.clone();
        let app = app.clone();

        tokio::spawn(async move {
            let tls_stream = match tls_acceptor.accept(tcp_stream).await {
                Ok(s) => s,
                Err(e) => {
                    debug!("OAuth TLS handshake failed from {}: {}", addr, e);
                    return;
                }
            };

            let io = hyper_util::rt::TokioIo::new(tls_stream);
            let service =
                hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let mut app = app.clone();
                    async move {
                        use tower::Service;
                        app.call(req).await
                    }
                });

            if let Err(e) =
                hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .serve_connection(io, service)
                    .await
            {
                debug!("OAuth connection error from {}: {}", addr, e);
            }
        });
    }
}

#[derive(serde::Deserialize)]
struct OAuthStartQuery {
    state: String,
}

/// OAuth start handler - redirect to Google OAuth
///
/// The redirect_uri points back to this server's /auth/callback endpoint.
/// After Google authenticates the user, it redirects back here, we exchange
/// the code for a token, verify the user, and complete the VPN authentication.
async fn oauth_start(
    axum::extract::State(state): axum::extract::State<OAuthState>,
    axum::extract::Query(query): axum::extract::Query<OAuthStartQuery>,
) -> axum::response::Response {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    info!(
        "OAuth /auth/start request received with state: {}",
        query.state
    );

    // Verify state token exists in pending auths
    {
        let pending = state.pending_oauths.read();
        if !pending.contains_key(&query.state) {
            warn!("OAuth start: invalid state token: {}", query.state);
            return (
                StatusCode::BAD_REQUEST,
                "Invalid or expired authentication state",
            )
                .into_response();
        }
    }

    let redirect_uri = format!("{}/auth/callback", state.oauth_base_url);

    let auth_url = format!(
        "https://accounts.google.com/o/oauth2/v2/auth?\
         client_id={}&\
         redirect_uri={}&\
         response_type=code&\
         scope=openid%20email%20profile&\
         state={}&\
         access_type=online&\
         prompt=consent",
        urlencoding::encode(&state.config.client_id),
        urlencoding::encode(&redirect_uri),
        urlencoding::encode(&query.state),
    );

    info!(
        "OAuth start: redirecting to Google for state: {} (callback: {})",
        query.state, redirect_uri
    );
    axum::response::Redirect::temporary(&auth_url).into_response()
}

/// Query params from the Google OAuth redirect to /auth/callback
#[derive(serde::Deserialize)]
struct OAuthCallbackQuery {
    code: String,
    state: String,
}

/// Server-side OAuth callback - Google redirects here after user authenticates.
///
/// This handles the entire flow server-side so standard OpenVPN clients
/// (Tunnelblick, OpenVPN Connect) work without needing a local HTTP server.
async fn oauth_callback(
    axum::extract::State(state): axum::extract::State<OAuthState>,
    axum::extract::Query(query): axum::extract::Query<OAuthCallbackQuery>,
) -> axum::response::Response {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use secrecy::ExposeSecret;

    info!("OAuth /auth/callback received for state: {}", query.state);

    // Verify state token
    {
        let pending = state.pending_oauths.read();
        if !pending.contains_key(&query.state) {
            warn!("OAuth callback: invalid state token: {}", query.state);
            return (StatusCode::BAD_REQUEST, axum::response::Html(
                "<html><body><h1>Authentication Failed</h1><p>Invalid or expired authentication state. Please try connecting again.</p></body></html>"
            )).into_response();
        }
    }

    // The redirect_uri must match exactly what was sent to Google in /auth/start
    let redirect_uri = format!("{}/auth/callback", state.oauth_base_url);

    // Exchange authorization code for tokens
    let client = reqwest::Client::new();
    let token_response = client
        .post("https://oauth2.googleapis.com/token")
        .form(&[
            ("code", query.code.as_str()),
            ("client_id", state.config.client_id.as_str()),
            ("client_secret", state.config.client_secret.expose_secret()),
            ("redirect_uri", redirect_uri.as_str()),
            ("grant_type", "authorization_code"),
        ])
        .send()
        .await;

    let token_response = match token_response {
        Ok(r) => r,
        Err(e) => {
            error!("OAuth token exchange failed: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, axum::response::Html(
                "<html><body><h1>Authentication Failed</h1><p>Token exchange failed. Please try again.</p></body></html>"
            )).into_response();
        }
    };

    if !token_response.status().is_success() {
        let body_text = token_response.text().await.unwrap_or_default();
        let redacted = redact_oauth_error(&body_text);
        error!("OAuth token exchange returned error: {}", redacted);
        return (StatusCode::INTERNAL_SERVER_ERROR, axum::response::Html(
            "<html><body><h1>Authentication Failed</h1><p>Token exchange failed. Please try again.</p></body></html>"
        )).into_response();
    }

    let token_data: serde_json::Value = match token_response.json().await {
        Ok(v) => v,
        Err(e) => {
            error!("Failed to parse OAuth token response: {}", e);
            return (StatusCode::INTERNAL_SERVER_ERROR, axum::response::Html(
                "<html><body><h1>Authentication Failed</h1><p>Internal error. Please try again.</p></body></html>"
            )).into_response();
        }
    };

    let access_token = match token_data["access_token"].as_str() {
        Some(t) => t,
        None => {
            error!("No access_token in OAuth response");
            return (StatusCode::INTERNAL_SERVER_ERROR, axum::response::Html(
                "<html><body><h1>Authentication Failed</h1><p>No access token received. Please try again.</p></body></html>"
            )).into_response();
        }
    };

    let userinfo_response = client
        .get("https://www.googleapis.com/oauth2/v3/userinfo")
        .bearer_auth(access_token)
        .send()
        .await;

    let userinfo: serde_json::Value = match userinfo_response {
        Ok(r) if r.status().is_success() => match r.json().await {
            Ok(v) => v,
            Err(e) => {
                error!("Failed to parse userinfo: {}", e);
                return (StatusCode::INTERNAL_SERVER_ERROR, axum::response::Html(
                        "<html><body><h1>Authentication Failed</h1><p>Internal error. Please try again.</p></body></html>"
                    )).into_response();
            }
        },
        _ => {
            error!("Userinfo request failed");
            return (StatusCode::INTERNAL_SERVER_ERROR, axum::response::Html(
                "<html><body><h1>Authentication Failed</h1><p>Could not verify identity. Please try again.</p></body></html>"
            )).into_response();
        }
    };

    let email = match userinfo["email"].as_str() {
        Some(e) => e.to_string(),
        None => {
            error!("No email in userinfo response");
            return (StatusCode::FORBIDDEN, axum::response::Html(
                "<html><body><h1>Authentication Failed</h1><p>No email in profile.</p></body></html>"
            )).into_response();
        }
    };

    // Check allowed domains
    if !state.config.allowed_domains.is_empty() {
        let email_domain = email.split('@').next_back().unwrap_or("");
        if !state
            .config
            .allowed_domains
            .iter()
            .any(|d| d == email_domain)
        {
            warn!(
                "OAuth: email {} not in allowed domains {:?}",
                email, state.config.allowed_domains
            );
            return (StatusCode::FORBIDDEN, axum::response::Html(
                "<html><body><h1>Access Denied</h1><p>Your email domain is not authorized for VPN access.</p></body></html>"
            )).into_response();
        }
    }

    info!("OAuth authentication successful for: {}", email);

    // Notify VPN server of auth completion
    if let Err(e) = state
        .auth_completed_tx
        .send(AuthCompleted {
            state: query.state,
            email: email.clone(),
        })
        .await
    {
        error!("Failed to send auth completion: {}", e);
        return (StatusCode::INTERNAL_SERVER_ERROR, axum::response::Html(
            "<html><body><h1>Authentication Failed</h1><p>Internal error. Please try again.</p></body></html>"
        )).into_response();
    }

    // Return a user-friendly success page
    let escaped_email = email
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;");
    axum::response::Html(format!(
        "<html><body style=\"font-family: sans-serif; text-align: center; margin-top: 80px;\">\
         <h1>VPN Authentication Successful</h1>\
         <p>Authenticated as <strong>{}</strong></p>\
         <p>Your VPN connection is being established. You can close this window.</p>\
         </body></html>",
        escaped_email
    ))
    .into_response()
}

/// Request body for the /auth/complete endpoint (POST from native corevpn client)
#[derive(serde::Deserialize)]
struct OAuthCompleteRequest {
    code: String,
    state: String,
}

/// OAuth complete handler - receives the auth code from the native corevpn client.
/// Kept for backward compatibility with the native client's local SSO service.
async fn oauth_complete(
    axum::extract::State(state): axum::extract::State<OAuthState>,
    axum::extract::Json(body): axum::extract::Json<OAuthCompleteRequest>,
) -> axum::response::Response {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use secrecy::ExposeSecret;

    info!("OAuth /auth/complete received for state: {}", body.state);

    // Verify state token
    {
        let pending = state.pending_oauths.read();
        if !pending.contains_key(&body.state) {
            warn!("OAuth complete: invalid state token: {}", body.state);
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({
                    "error": "Invalid or expired authentication state"
                })),
            )
                .into_response();
        }
    }

    // The redirect_uri must match exactly what was sent to Google in /auth/start
    let redirect_uri = format!("{}/auth/callback", state.oauth_base_url);

    // Exchange authorization code for tokens
    let client = reqwest::Client::new();
    let token_response = client
        .post("https://oauth2.googleapis.com/token")
        .form(&[
            ("code", body.code.as_str()),
            ("client_id", state.config.client_id.as_str()),
            ("client_secret", state.config.client_secret.expose_secret()),
            ("redirect_uri", redirect_uri.as_str()),
            ("grant_type", "authorization_code"),
        ])
        .send()
        .await;

    let token_response = match token_response {
        Ok(r) => r,
        Err(e) => {
            error!("OAuth token exchange failed: {}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(serde_json::json!({
                    "error": "Token exchange failed"
                })),
            )
                .into_response();
        }
    };

    if !token_response.status().is_success() {
        let body_text = token_response.text().await.unwrap_or_default();
        let redacted = redact_oauth_error(&body_text);
        error!("OAuth token exchange returned error: {}", redacted);
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(serde_json::json!({
                "error": "Token exchange failed"
            })),
        )
            .into_response();
    }

    let token_data: serde_json::Value = match token_response.json().await {
        Ok(v) => v,
        Err(e) => {
            error!("Failed to parse OAuth token response: {}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(serde_json::json!({
                    "error": "Token parse failed"
                })),
            )
                .into_response();
        }
    };

    // Get user info from the access token
    let access_token = match token_data["access_token"].as_str() {
        Some(t) => t,
        None => {
            error!("No access_token in OAuth response");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(serde_json::json!({
                    "error": "No access token"
                })),
            )
                .into_response();
        }
    };

    let userinfo_response = client
        .get("https://www.googleapis.com/oauth2/v3/userinfo")
        .bearer_auth(access_token)
        .send()
        .await;

    let userinfo: serde_json::Value = match userinfo_response {
        Ok(r) if r.status().is_success() => match r.json().await {
            Ok(v) => v,
            Err(e) => {
                error!("Failed to parse userinfo: {}", e);
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    axum::Json(serde_json::json!({
                        "error": "Userinfo parse failed"
                    })),
                )
                    .into_response();
            }
        },
        Ok(r) => {
            error!("Userinfo request failed with status: {}", r.status());
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(serde_json::json!({
                    "error": "Userinfo request failed"
                })),
            )
                .into_response();
        }
        Err(e) => {
            error!("Userinfo request failed: {}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(serde_json::json!({
                    "error": "Userinfo request failed"
                })),
            )
                .into_response();
        }
    };

    let email = match userinfo["email"].as_str() {
        Some(e) => e.to_string(),
        None => {
            error!("No email in userinfo response");
            return (
                StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({
                    "error": "No email in profile"
                })),
            )
                .into_response();
        }
    };

    // Check allowed domains
    if !state.config.allowed_domains.is_empty() {
        let email_domain = email.split('@').next_back().unwrap_or("");
        if !state
            .config
            .allowed_domains
            .iter()
            .any(|d| d == email_domain)
        {
            warn!(
                "OAuth: email {} not in allowed domains {:?}",
                email, state.config.allowed_domains
            );
            return (
                StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({
                    "error": "Your email domain is not authorized for VPN access"
                })),
            )
                .into_response();
        }
    }

    info!("OAuth authentication successful for: {}", email);

    // Notify VPN server of auth completion
    if let Err(e) = state
        .auth_completed_tx
        .send(AuthCompleted {
            state: body.state,
            email: email.clone(),
        })
        .await
    {
        error!("Failed to send auth completion: {}", e);
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(serde_json::json!({
                "error": "Internal error"
            })),
        )
            .into_response();
    }

    // Return success to the client's SSO service
    axum::Json(serde_json::json!({
        "status": "ok",
        "email": email,
    }))
    .into_response()
}

#[cfg(test)]
mod revocation_tests {
    #[test]
    fn a_soft_limit_is_raised_never_past_the_hard_one_nor_lowered() {
        use super::raised_soft_limit as raised;
        // (toward the target, never past the hard limit: never EINVAL)
        assert_eq!(raised(256, 512, 65536), 512);
        assert_eq!(raised(1024, 1_000_000, 65536), 65536);
        // (unlimited, e.g. macOS's default, to its target)
        assert_eq!(raised(256, u64::MAX, 10240), 10240);
        // (never lowered: a process limit above 256 is kept)
        assert_eq!(raised(100_000, 1_000_000, 65536), 100_000);
        assert_eq!(raised(8000, u64::MAX, 256), 8000);
        assert_eq!(raised(100, 200, 256), 200);
    }

    use super::*;
    use corevpn_protocol::RevocationCheck;

    /// A server with TLS disabled (no certificates) and no connection log
    async fn test_server(dir: &Path) -> VpnServer {
        let mut config = ServerConfig::default_config("vpn.example.com");
        config.server.data_dir = dir.to_path_buf();
        config.logging.connection_mode = ConnectionLogMode::None;
        VpnServer::new(config).await.unwrap()
    }

    #[test]
    fn staged_temporaries_of_a_key_are_found() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("ca.key");
        std::fs::write(dir.path().join(".ca.key.new.12.ab.tmp"), "k").unwrap();
        std::fs::write(dir.path().join(".ta.key.new.12.ab.tmp"), "t").unwrap();
        assert_eq!(
            staged_temporaries(&key),
            vec![dir.path().join(".ca.key.new.12.ab.tmp")]
        );
        // (a long name's temporary file holds only its first 100 bytes)
        let long = "k".repeat(120);
        let short = format!(".{}.12.ab.tmp", &format!("{long}.new")[..100]);
        std::fs::write(dir.path().join(&short), "k").unwrap();
        assert_eq!(
            staged_temporaries(&dir.path().join(&long)),
            vec![dir.path().join(short)]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_hard_linked_ta_key_is_never_shared() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let ta = dir.path().join("ta.key");
        std::fs::write(&ta, "k").unwrap();
        std::fs::set_permissions(&ta, std::fs::Permissions::from_mode(0o600)).unwrap();
        let group = Some(std::fs::metadata(&ta).unwrap().gid());
        std::fs::hard_link(&ta, dir.path().join("elsewhere")).unwrap();
        assert!(!share_ta_key(&ta, group));
        assert_eq!(
            std::fs::metadata(&ta).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::remove_file(dir.path().join("elsewhere")).unwrap();
        assert!(share_ta_key(&ta, group));
    }

    #[test]
    fn a_ta_key_the_server_cannot_read_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = ServerConfig::default_config("vpn.example.com");
        config.server.data_dir = dir.path().to_path_buf();
        config.security.tls_auth = true;
        // (none: without tls-auth, as the web UI issues; not a regular
        // file, or not text: refused, never tls-auth quietly dropped)
        assert!(VpnServer::load_tls_auth_key(&config).unwrap().is_none());
        std::fs::create_dir(config.ta_key_path()).unwrap();
        assert!(VpnServer::load_tls_auth_key(&config).is_err());
        std::fs::remove_dir(config.ta_key_path()).unwrap();
        std::fs::write(config.ta_key_path(), [0xff, 0xfe, 0x00]).unwrap();
        assert!(VpnServer::load_tls_auth_key(&config).is_err());
        std::fs::remove_file(config.ta_key_path()).unwrap();
        // (empty: none; other text that is not a whole static key: refused)
        std::fs::write(config.ta_key_path(), "\n").unwrap();
        assert!(VpnServer::load_tls_auth_key(&config).unwrap().is_none());
        std::fs::write(config.ta_key_path(), "abcd\n").unwrap();
        assert!(VpnServer::load_tls_auth_key(&config).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(config.ta_key_path(), "x").unwrap();
            std::fs::set_permissions(config.ta_key_path(), std::fs::Permissions::from_mode(0o000))
                .unwrap();
            // (root reads anyway)
            if std::fs::read(config.ta_key_path()).is_err() {
                assert!(VpnServer::load_tls_auth_key(&config).is_err());
            }
        }
    }

    #[test]
    fn control_messages_are_framed_by_nul() {
        let addr: SocketAddr = ([192, 0, 2, 1], 1194).into();
        let mut framing = ControlFraming::default();
        let mut complete = |plaintext: &[u8]| framing.complete(plaintext, addr);
        assert!(complete(b"PUSH_REQ").is_empty());
        assert_eq!(complete(b"UEST\0"), b"PUSH_REQUEST\0");
        // An overlong message is dropped through its end, not reframed
        let overlong = vec![b'x'; CONTROL_MESSAGE_LIMIT + 1];
        assert!(complete(&overlong).is_empty());
        assert!(complete(b"PUSH_REQUEST").is_empty());
        assert_eq!(complete(b"\0PUSH_REQUEST\0"), b"PUSH_REQUEST\0");
    }

    #[tokio::test]
    async fn stale_tls_auth_hard_resets_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut server = test_server(dir.path()).await;
        let ta_key = [7u8; 256];
        server.tls_auth_key = Some(Arc::new(ta_key));
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut client = ProtocolSession::new_client(CipherSuite::default());
        client.set_tls_auth(HmacAuth::from_ta_key(&ta_key, false, None).unwrap());
        let wire = client.create_hard_reset_client().unwrap();
        // The same packet, validly signed, but sent two hours ago:
        // [opcode, session id] [HMAC] [packet id] [time] [rest]
        let resigned = |time: u32| {
            let mut hmac_input = wire[41..45].to_vec();
            hmac_input.extend_from_slice(&time.to_be_bytes());
            hmac_input.extend_from_slice(&wire[..9]);
            hmac_input.extend_from_slice(&wire[49..]);
            let hmac = HmacAuth::from_ta_key(&ta_key, false, None)
                .unwrap()
                .authenticate(&hmac_input);
            let mut packet = wire[..9].to_vec();
            packet.extend_from_slice(&hmac);
            packet.extend_from_slice(&wire[41..45]);
            packet.extend_from_slice(&time.to_be_bytes());
            packet.extend_from_slice(&wire[49..]);
            packet
        };
        let now = u32::from_be_bytes(wire[45..49].try_into().unwrap());
        // Loopback peers: the server's replies to them are always sendable
        let old: SocketAddr = ([127, 0, 0, 103], 1194).into();
        handle_hard_reset(&server, &socket, old, &resigned(now - 7200))
            .await
            .unwrap();
        assert!(!server.connections.read().contains_key(&old));
        // Re-signed with the current time it is accepted (the check above
        // refused it for its time, not its signature)
        let fresh: SocketAddr = ([127, 0, 0, 104], 1194).into();
        handle_hard_reset(&server, &socket, fresh, &resigned(now))
            .await
            .unwrap();
        assert!(server.connections.read().contains_key(&fresh));
    }

    #[tokio::test]
    async fn sessions_replaced_at_one_address_stay_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let mut server = test_server(dir.path()).await;
        server.tls_auth_key = None;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer: SocketAddr = ([127, 0, 0, 105], 1194).into();
        for _ in 0..3 * MAX_UNCONFIRMED_SESSIONS {
            let mut client = ProtocolSession::new_client(CipherSuite::default());
            handle_hard_reset(
                &server,
                &socket,
                peer,
                &client.create_hard_reset_client().unwrap(),
            )
            .await
            .unwrap();
        }
        let queued = server.recent_sessions.lock().len();
        assert!(
            queued <= MAX_UNCONFIRMED_SESSIONS + MAX_UNCONFIRMED_SESSIONS / 8 + 1,
            "{queued} queued"
        );
    }

    #[tokio::test]
    async fn only_valid_hard_resets_evict_unconfirmed_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let mut server = test_server(dir.path()).await;
        let ta_key = Arc::new([7u8; 256]);
        server.tls_auth_key = Some(ta_key.clone());
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // The limit is reached
        for port in 0..MAX_UNCONFIRMED_SESSIONS as u16 {
            let addr: SocketAddr = ([192, 0, 2, 9], port).into();
            let id = ConnectionId::new();
            let conn = Connection::new(addr, CipherSuite::default(), id);
            server.connections.write().insert(addr, conn);
            server
                .recent_sessions
                .lock()
                .push_back((Instant::now(), addr, id));
        }
        let oldest: SocketAddr = ([192, 0, 2, 9], 0).into();
        let hard_reset = |key: [u8; 256]| {
            let mut client = ProtocolSession::new_client(CipherSuite::default());
            client.set_tls_auth(HmacAuth::from_ta_key(&key, false, None).unwrap());
            client.create_hard_reset_client().unwrap()
        };

        // A forged one (wrong key) is refused and evicts nothing
        let peer: SocketAddr = ([127, 0, 0, 101], 1194).into();
        assert!(
            handle_hard_reset(&server, &socket, peer, &hard_reset([8u8; 256]))
                .await
                .is_err()
        );
        assert!(server.connections.read().contains_key(&oldest));
        assert!(!server.connections.read().contains_key(&peer));

        // A valid one makes room by evicting the oldest unconfirmed session
        let valid = hard_reset(*ta_key);
        handle_hard_reset(&server, &socket, peer, &valid)
            .await
            .unwrap();
        assert!(!server.connections.read().contains_key(&oldest));
        assert!(server.connections.read().contains_key(&peer));
        assert_eq!(server.connections.read().len(), MAX_UNCONFIRMED_SESSIONS);

        // Replayed from another address, it creates nothing
        let elsewhere: SocketAddr = ([127, 0, 0, 102], 1194).into();
        handle_hard_reset(&server, &socket, elsewhere, &valid)
            .await
            .unwrap();
        assert!(!server.connections.read().contains_key(&elsewhere));
        assert!(
            server
                .connections
                .read()
                .contains_key(&([192, 0, 2, 9], 1).into())
        );
    }

    #[tokio::test]
    async fn removed_sessions_return_their_address() {
        let dir = tempfile::tempdir().unwrap();
        let server = test_server(dir.path()).await;
        let free = server.address_pool.available_v4();
        let ca = corevpn_crypto::CertificateAuthority::new("CA", "Org", 30).unwrap();
        let cert = ca.issue_client_certificate("alice", None, 30).unwrap();
        let der = pem::parse(&cert.cert_pem).unwrap();

        let add = |port: u16| {
            let addr: SocketAddr = ([192, 0, 2, 1], port).into();
            let mut conn = Connection::new(addr, CipherSuite::default(), ConnectionId::new());
            conn.vpn_address = Some(server.address_pool.allocate().unwrap());
            conn.cert_identity =
                Some(corevpn_crypto::CertificateIdentity::from_der(der.contents()).unwrap());
            server.connections.write().insert(addr, conn);
        };

        // Revoked session
        add(1);
        assert_eq!(server.address_pool.available_v4(), free - 1);
        corevpn_config::RevocationList::update(&server.config.revocation_list_path(), |l| {
            l.revoke("alice")
        })
        .unwrap();
        server.revocation.refresh();
        disconnect_revoked_sessions(&server).await;
        assert!(server.connections.read().is_empty());
        assert_eq!(server.address_pool.available_v4(), free);

        // Stale session
        add(2);
        cleanup_stale_connections(&server, Duration::ZERO).await;
        assert!(server.connections.read().is_empty());
        assert_eq!(server.address_pool.available_v4(), free);
        // A refused session lingers only until its refusal is delivered:
        // with nothing unacknowledged, the control timer removes it
        add(4);
        let refused: SocketAddr = ([192, 0, 2, 1], 4).into();
        server
            .connections
            .write()
            .get_mut(&refused)
            .unwrap()
            .closing = Some((Instant::now(), DisconnectReason::AuthFailure));
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        send_control_timers(&server, &socket).await;
        assert!(!server.connections.read().contains_key(&refused));
        assert_eq!(server.address_pool.available_v4(), free);

        // A connection that replaced the selected one is left alone
        add(3);
        let addr: SocketAddr = ([192, 0, 2, 1], 3).into();
        remove_connection_if(
            &server,
            &mut server.connections.write(),
            &addr,
            ConnectionId::new(),
        );
        assert!(server.connections.read().contains_key(&addr));
        assert_eq!(server.address_pool.available_v4(), free - 1);
    }

    #[tokio::test]
    async fn new_session_id_is_provisional_until_authenticated() {
        let dir = tempfile::tempdir().unwrap();
        let server = test_server(dir.path()).await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = socket.local_addr().unwrap();
        let mut first = ProtocolSession::new_client(CipherSuite::default());
        let hard_reset = first.create_hard_reset_client().unwrap();
        handle_hard_reset(&server, &socket, peer, &hard_reset)
            .await
            .unwrap();
        let live = server.connections.read()[&peer].connection_id;

        // A hard reset with another session ID (a restart, or a spoofed or
        // replayed packet) starts a successor; the live session stays
        let mut second = ProtocolSession::new_client(CipherSuite::default());
        let hard_reset = second.create_hard_reset_client().unwrap();
        handle_hard_reset(&server, &socket, peer, &hard_reset)
            .await
            .unwrap();
        let successor_id = {
            let map = server.connections.read();
            let successor = map[&peer].successor.as_ref().expect("successor");
            assert_eq!(map[&peer].connection_id, live);
            assert_eq!(
                successor.protocol.remote_session_id(),
                Some(second.local_session_id())
            );
            successor.connection_id
        };

        // Its retry is answered by the successor, not treated as yet
        // another session
        handle_hard_reset(&server, &socket, peer, &hard_reset)
            .await
            .unwrap();
        assert_eq!(
            server.connections.read()[&peer]
                .successor
                .as_ref()
                .unwrap()
                .connection_id,
            successor_id
        );

        // Not authenticated (no completed TLS handshake): not promoted
        promote_successor(&server, peer, successor_id).await;
        assert_eq!(server.connections.read()[&peer].connection_id, live);

        // Once the live session is removed, the successor takes its place
        assert!(
            remove_connection_if(&server, &mut server.connections.write(), &peer, live).is_some()
        );
        assert_eq!(server.connections.read()[&peer].connection_id, successor_id);
    }

    /// Next datagram the server sent to the test socket, if any soon
    async fn next_datagram(socket: &UdpSocket) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 4096];
        tokio::time::timeout(Duration::from_millis(200), socket.recv(&mut buf))
            .await
            .ok()
            .map(|n| buf[..n.unwrap()].to_vec())
    }

    #[tokio::test]
    async fn tls_from_an_unconfirmed_peer_waits_for_confirmation() {
        let dir = tempfile::tempdir().unwrap();
        let (ca, _) =
            corevpn_config::generator::initialize_pki(dir.path(), "vpn.example.com", "Org")
                .unwrap();
        let mut config = ServerConfig::default_config("vpn.example.com");
        config.server.data_dir = dir.path().to_path_buf();
        config.logging.connection_mode = ConnectionLogMode::None;
        config.security.tls_auth = false;
        let server = VpnServer::new(config).await.unwrap();
        assert!(server.tls_config.is_some());
        // The server answers the test socket itself
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = socket.local_addr().unwrap();

        let mut client = ProtocolSession::new_client(CipherSuite::default());
        let hard_reset = client.create_hard_reset_client().unwrap();
        handle_hard_reset(&server, &socket, peer, &hard_reset)
            .await
            .unwrap();
        let response = next_datagram(&socket).await.expect("hard reset response");
        client.process_packet(&response).unwrap();
        // Withhold the ACK that would confirm us
        let confirming_ack = client.create_ack_packet().expect("ACK of the response");

        let client_cert = ca.issue_client_certificate("alice", None, 30).unwrap();
        let tls_config = corevpn_protocol::create_client_config(
            load_certs_from_pem(ca.certificate_pem()).unwrap(),
            Some((
                load_certs_from_pem(&client_cert.cert_pem).unwrap(),
                load_key_from_pem(&client_cert.key_pem).unwrap(),
            )),
        )
        .unwrap();
        let mut tls = corevpn_protocol::TlsClientHandler::new(
            tls_config,
            rustls::pki_types::ServerName::try_from("vpn.example.com")
                .unwrap()
                .to_owned(),
        )
        .unwrap();
        let mut hello = Vec::new();
        while let Some(out) = tls.get_outgoing().unwrap() {
            hello.extend(client.create_control_packets(out).unwrap());
        }
        hello.extend(client.take_queued_control_packets().unwrap());
        assert!(!hello.is_empty());

        // Unconfirmed: buffered, no TLS work and no TLS data sent back
        for packet in &hello {
            handle_control_packet(&server, &socket, peer, packet)
                .await
                .unwrap();
        }
        assert!(!server.connections.read()[&peer].unconfirmed_tls.is_empty());
        while let Some(packet) = next_datagram(&socket).await {
            assert_ne!(
                OpCode::from_byte(packet[0]).unwrap(),
                OpCode::ControlV1,
                "TLS data sent to an unconfirmed peer"
            );
        }

        // The ACK alone confirms the peer: the buffered ClientHello is
        // processed and the server's TLS flight goes out
        handle_control_packet(&server, &socket, peer, &confirming_ack)
            .await
            .unwrap();
        assert!(server.connections.read()[&peer].unconfirmed_tls.is_empty());
        let mut tls_sent = false;
        while let Some(packet) = next_datagram(&socket).await {
            tls_sent |= OpCode::from_byte(packet[0]).unwrap() == OpCode::ControlV1;
        }
        assert!(tls_sent, "no TLS data after confirmation");
    }

    #[test]
    fn log_truncation_respects_character_boundaries() {
        let text = format!("{}é{}", "a".repeat(199), "b".repeat(50));
        assert_eq!(truncate_for_log(&text), format!("{}...", "a".repeat(199)));
        assert_eq!(truncate_for_log("short"), "short");
        assert!(redact_oauth_error(&"ü".repeat(300)).ends_with("..."));
    }

    /// A server with a post-quantum PKI and no tls-auth, and its CA
    async fn pq_test_server(dir: &Path) -> (VpnServer, corevpn_crypto::CertificateAuthority) {
        let (ca, _) =
            corevpn_config::generator::initialize_pki(dir, "vpn.example.com", "Org").unwrap();
        let mut config = ServerConfig::default_config("vpn.example.com");
        config.server.data_dir = dir.to_path_buf();
        config.logging.connection_mode = ConnectionLogMode::None;
        config.security.tls_auth = false;
        (VpnServer::new(config).await.unwrap(), ca)
    }

    /// A client session for "alice" (hard reset sent) and its TLS client,
    /// optionally sending records of at most `fragment` bytes
    async fn start_client(
        server: &VpnServer,
        socket: &UdpSocket,
        peer: SocketAddr,
        ca: &corevpn_crypto::CertificateAuthority,
        fragment: Option<usize>,
    ) -> (ProtocolSession, corevpn_protocol::TlsClientHandler) {
        // A wide send window: tests can deliver a whole flight at once
        let mut client = ProtocolSession::new_client_with_reliable_config(
            CipherSuite::default(),
            corevpn_protocol::ReliableConfig {
                window_size: 64,
                ..Default::default()
            },
        );
        let hard_reset = client.create_hard_reset_client().unwrap();
        handle_hard_reset(server, socket, peer, &hard_reset)
            .await
            .unwrap();
        let client_cert = ca.issue_client_certificate("alice", None, 30).unwrap();
        let tls_config = corevpn_protocol::create_client_config(
            load_certs_from_pem(ca.certificate_pem()).unwrap(),
            Some((
                load_certs_from_pem(&client_cert.cert_pem).unwrap(),
                load_key_from_pem(&client_cert.key_pem).unwrap(),
            )),
        )
        .unwrap();
        let mut tls_config = (*tls_config).clone();
        tls_config.max_fragment_size = fragment;
        let tls = corevpn_protocol::TlsClientHandler::new(
            std::sync::Arc::new(tls_config),
            rustls::pki_types::ServerName::try_from("vpn.example.com")
                .unwrap()
                .to_owned(),
        )
        .unwrap();
        (client, tls)
    }

    /// Exchange packets between the client and the server until nothing
    /// moves. With `hold_final`, the client's latest packet of its final
    /// handshake flight is held back (when nothing moves any more, it is
    /// the flight's last) and returned.
    async fn pump_handshake(
        server: &VpnServer,
        socket: &UdpSocket,
        peer: SocketAddr,
        client: &mut ProtocolSession,
        tls: &mut corevpn_protocol::TlsClientHandler,
        hold_final: bool,
    ) -> Option<Bytes> {
        let mut held: Option<Bytes> = None;
        loop {
            let mut moved = false;
            while let Some(packet) = next_datagram(socket).await {
                moved = true;
                if let Ok(ProcessedPacket::TlsData(records)) = client.process_packet(&packet) {
                    tls.process_tls_records(records).unwrap();
                }
            }
            // The client's final flight (after which its handshake is
            // complete) is the one held back
            let finishing = hold_final && tls.is_handshake_complete();
            let mut out = Vec::new();
            while let Some(data) = tls.get_outgoing().unwrap() {
                out.extend(client.create_control_packets(data).unwrap());
            }
            out.extend(client.take_queued_control_packets().unwrap());
            out.extend(client.create_ack_packet());
            for packet in out {
                moved = true;
                let packet =
                    if finishing && OpCode::from_byte(packet[0]).unwrap() == OpCode::ControlV1 {
                        match held.replace(packet) {
                            Some(previous) => previous,
                            None => continue,
                        }
                    } else {
                        packet
                    };
                handle_control_packet(server, socket, peer, &packet)
                    .await
                    .unwrap();
            }
            if !moved {
                return held;
            }
        }
    }

    #[tokio::test]
    async fn sessions_beyond_max_clients_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (mut server, ca) = pq_test_server(dir.path()).await;
        server.config.server.max_clients = 1;
        let first_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first = first_socket.local_addr().unwrap();
        let (mut client, mut tls) = start_client(&server, &first_socket, first, &ca, None).await;
        pump_handshake(&server, &first_socket, first, &mut client, &mut tls, false).await;
        assert!(tls.is_handshake_complete());

        // A second client gets no TLS handshake while the first is there
        let second_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = second_socket.local_addr().unwrap();
        let (mut client2, mut tls2) =
            start_client(&server, &second_socket, second, &ca, None).await;
        let response = next_datagram(&second_socket).await.unwrap();
        client2.process_packet(&response).unwrap();
        // Its ACK of our response confirms it, then its ClientHello
        let mut packets: Vec<Bytes> = client2.create_ack_packet().into_iter().collect();
        while let Some(out) = tls2.get_outgoing().unwrap() {
            packets.extend(client2.create_control_packets(out).unwrap());
        }
        let mut results = Vec::new();
        for packet in &packets {
            results.push(handle_control_packet(&server, &second_socket, second, packet).await);
        }
        assert!(
            results.iter().any(|r| r
                .as_ref()
                .is_err_and(|e| e.to_string().contains("server is full"))),
            "{results:?}"
        );
        assert!(server.connections.read()[&second].closing.is_some());
        // The client is told: its TLS fails on the alert
        let mut failed = false;
        while let Some(packet) = next_datagram(&second_socket).await {
            if let Ok(ProcessedPacket::TlsData(records)) = client2.process_packet(&packet) {
                failed |= tls2.process_tls_records(records).is_err();
            }
        }
        assert!(failed, "the client saw the refusal");

        // Once the first is gone, there is room again
        let removed = remove_connections_where(&server, |c| c.peer_addr == first);
        assert_eq!(removed.len(), 1);
        assert_eq!(server.admitted_sessions.load(Ordering::Relaxed), 0);
        let third_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let third = third_socket.local_addr().unwrap();
        let (mut client3, mut tls3) = start_client(&server, &third_socket, third, &ca, None).await;
        pump_handshake(
            &server,
            &third_socket,
            third,
            &mut client3,
            &mut tls3,
            false,
        )
        .await;
        assert!(tls3.is_handshake_complete());
    }

    #[tokio::test]
    async fn the_servers_cipher_is_preferred_when_offered() {
        let dir = tempfile::tempdir().unwrap();
        // Configured: chacha20-poly1305 (the default)
        let (server, ca) = pq_test_server(dir.path()).await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = socket.local_addr().unwrap();
        let (mut client, mut tls) = start_client(&server, &socket, peer, &ca, None).await;
        pump_handshake(&server, &socket, peer, &mut client, &mut tls, false).await;
        // A stock OpenVPN 2.6 list, AES first
        let km = corevpn_protocol::KeyMethodV2 {
            pre_master: [1; 48],
            random1: [2; 32],
            random2: [3; 32],
            options: "V4,dev-type tun".to_string(),
            username: None,
            password: None,
            peer_info: Some(
                "IV_VER=2.6.12\nIV_CIPHERS=AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\n".to_string(),
            ),
        };
        tls.write_plaintext(&km.encode(false)).unwrap();
        pump_handshake(&server, &socket, peer, &mut client, &mut tls, false).await;
        assert_eq!(
            server.connections.read()[&peer].data_cipher.as_deref(),
            Some("CHACHA20-POLY1305")
        );
    }

    /// A new client's ClientHello from `peer`: whether it was refused as
    /// the server being full
    async fn hello_refused(
        server: &VpnServer,
        ca: &corevpn_crypto::CertificateAuthority,
        socket: &UdpSocket,
        peer: SocketAddr,
    ) -> bool {
        let (mut client, mut tls) = start_client(server, socket, peer, ca, None).await;
        let response = next_datagram(socket).await.unwrap();
        client.process_packet(&response).unwrap();
        let mut packets: Vec<Bytes> = client.create_ack_packet().into_iter().collect();
        while let Some(out) = tls.get_outgoing().unwrap() {
            packets.extend(client.create_control_packets(out).unwrap());
        }
        let mut refused = false;
        for packet in &packets {
            refused |= handle_control_packet(server, socket, peer, packet)
                .await
                .is_err_and(|e| e.to_string().contains("server is full"));
        }
        refused
    }

    #[tokio::test]
    async fn a_failed_hard_reset_response_keeps_the_session() {
        let dir = tempfile::tempdir().unwrap();
        let server = test_server(dir.path()).await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Sending to port 0 fails (EINVAL)
        let peer: SocketAddr = ([127, 0, 0, 1], 0).into();
        let mut client = ProtocolSession::new_client(CipherSuite::default());
        let hard_reset = client.create_hard_reset_client().unwrap();
        handle_hard_reset(&server, &socket, peer, &hard_reset)
            .await
            .unwrap();
        {
            let mut connections = server.connections.write();
            let conn = connections.get_mut(&peer).expect("the session is kept");
            assert!(
                conn.protocol.resend_hard_reset_response().is_some(),
                "resent later"
            );
        }
        // Its retry is answered; that failing is not an error either
        handle_hard_reset(&server, &socket, peer, &hard_reset)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn at_max_clients_a_silent_session_makes_room() {
        let dir = tempfile::tempdir().unwrap();
        let (mut server, ca) = pq_test_server(dir.path()).await;
        server.config.server.max_clients = 1;
        let logger = Arc::new(crate::connection_log::MemoryConnectionLogger::new(1000));
        server.connection_logger = logger.clone();
        let first_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first = first_socket.local_addr().unwrap();
        let (mut client, mut tls) = start_client(&server, &first_socket, first, &ca, None).await;
        pump_handshake(&server, &first_socket, first, &mut client, &mut tls, false).await;
        server
            .connections
            .write()
            .get_mut(&first)
            .unwrap()
            .protocol
            .set_state(ProtocolState::Established);
        let first_id = server.connections.read()[&first].connection_id;

        // Packets from a session whose peer has not confirmed it (e.g.
        // spoofed) evict nothing, even once the first session is silent
        server
            .connections
            .write()
            .get_mut(&first)
            .unwrap()
            .last_activity = Instant::now() - SILENT_SESSION_LIMIT - Duration::from_secs(1);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = socket.local_addr().unwrap();
        let (mut spoofer, mut spoofer_tls) = start_client(&server, &socket, peer, &ca, None).await;
        while let Some(out) = spoofer_tls.get_outgoing().unwrap() {
            for packet in spoofer.create_control_packets(out).unwrap() {
                let _ = handle_control_packet(&server, &socket, peer, &packet).await;
            }
        }
        assert!(
            server.connections.read().contains_key(&first),
            "not evicted"
        );
        server
            .connections
            .write()
            .get_mut(&first)
            .unwrap()
            .last_activity = Instant::now();

        // While the first session is live, the server is full
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = socket.local_addr().unwrap();
        assert!(
            hello_refused(&server, &ca, &socket, peer).await,
            "a live session is kept"
        );
        assert!(server.connections.read().contains_key(&first));

        // Once it has been silent beyond the pushed ping-restart, it gives
        // its place
        server
            .connections
            .write()
            .get_mut(&first)
            .unwrap()
            .last_activity = Instant::now() - SILENT_SESSION_LIMIT - Duration::from_secs(1);
        // ...unless the count is above the limit (an exempted successor
        // elsewhere): one eviction would not make room
        server.admitted_sessions.store(2, Ordering::Relaxed);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = socket.local_addr().unwrap();
        assert!(hello_refused(&server, &ca, &socket, peer).await);
        assert!(
            server.connections.read().contains_key(&first),
            "not evicted"
        );
        server.admitted_sessions.store(1, Ordering::Relaxed);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = socket.local_addr().unwrap();
        assert!(
            !hello_refused(&server, &ca, &socket, peer).await,
            "admitted"
        );
        assert!(!server.connections.read().contains_key(&first));
        assert_eq!(server.admitted_sessions.load(Ordering::Relaxed), 1);
        // Its disconnect is logged once
        let events = logger.query_connection(first_id).await.unwrap().unwrap();
        let disconnects = events
            .iter()
            .filter(|e| matches!(e, ConnectionEvent::Disconnected { .. }))
            .count();
        assert_eq!(disconnects, 1, "{events:?}");
    }

    #[tokio::test]
    async fn a_successor_of_an_uncounted_session_respects_max_clients() {
        let dir = tempfile::tempdir().unwrap();
        let (mut server, ca) = pq_test_server(dir.path()).await;
        server.config.server.max_clients = 1;
        let first_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first = first_socket.local_addr().unwrap();
        let (mut client, mut tls) = start_client(&server, &first_socket, first, &ca, None).await;
        pump_handshake(&server, &first_socket, first, &mut client, &mut tls, false).await;
        assert_eq!(server.admitted_sessions.load(Ordering::Relaxed), 1);

        // Another client: a session it never confirms, then a second one
        // (a successor of the first) that it does
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = socket.local_addr().unwrap();
        let _ = start_client(&server, &socket, peer, &ca, None).await;
        while next_datagram(&socket).await.is_some() {}
        let (mut client2, mut tls2) = start_client(&server, &socket, peer, &ca, None).await;
        assert!(server.connections.read()[&peer].successor.is_some());
        let response = next_datagram(&socket).await.unwrap();
        client2.process_packet(&response).unwrap();
        let mut packets: Vec<Bytes> = client2.create_ack_packet().into_iter().collect();
        while let Some(out) = tls2.get_outgoing().unwrap() {
            packets.extend(client2.create_control_packets(out).unwrap());
        }
        let mut results = Vec::new();
        for packet in &packets {
            results.push(handle_control_packet(&server, &socket, peer, packet).await);
        }
        assert!(
            results.iter().any(|r| r
                .as_ref()
                .is_err_and(|e| e.to_string().contains("server is full"))),
            "{results:?}"
        );
        assert_eq!(server.admitted_sessions.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn a_key_method_beyond_the_tls_plaintext_buffer_is_read_whole() {
        let dir = tempfile::tempdir().unwrap();
        let (server, ca) = pq_test_server(dir.path()).await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = socket.local_addr().unwrap();
        let (mut client, mut tls) = start_client(&server, &socket, peer, &ca, None).await;
        pump_handshake(&server, &socket, peer, &mut client, &mut tls, false).await;
        assert!(tls.is_handshake_complete());
        assert!(server.connections.read()[&peer].awaiting_key_method);

        // More than rustls buffers before a read (its 16 KB limit, checked
        // before each further record)
        let mut peer_info = String::from("IV_VER=2.6.12\nIV_CIPHERS=CHACHA20-POLY1305\n");
        while peer_info.len() < 40_000 {
            peer_info.push_str("UV_SOME_SETTING=some-long-value-for-testing\n");
        }
        let km = corevpn_protocol::KeyMethodV2 {
            pre_master: [1; 48],
            random1: [2; 32],
            random2: [3; 32],
            options: "V4,dev-type tun".to_string(),
            username: None,
            password: None,
            peer_info: Some(peer_info),
        };
        tls.write_plaintext(&km.encode(false)).unwrap();
        // Delivered all at once (the first packet last, so the others wait
        // out of order): more TLS records than rustls takes before a read
        let mut packets = Vec::new();
        while let Some(data) = tls.get_outgoing().unwrap() {
            packets.extend(client.create_control_packets(data).unwrap());
        }
        assert!(packets.len() > 16, "{} packets", packets.len());
        packets.rotate_left(1);
        for packet in &packets {
            handle_control_packet(&server, &socket, peer, packet)
                .await
                .unwrap();
        }
        pump_handshake(&server, &socket, peer, &mut client, &mut tls, false).await;
        let connections = server.connections.read();
        let conn = &connections[&peer];
        assert!(conn.closing.is_none());
        assert!(!conn.awaiting_key_method, "key_method read and accepted");
        assert!(conn.partial_key_method.is_empty());
        assert_eq!(conn.data_cipher.as_deref(), Some("CHACHA20-POLY1305"));
    }

    #[tokio::test]
    async fn a_client_revoked_during_its_handshake_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (server, ca) = pq_test_server(dir.path()).await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = socket.local_addr().unwrap();
        // Small records, as OpenSSL-based clients send: the Certificate is
        // verified packets before the flight's Finished arrives
        let (mut client, mut tls) = start_client(&server, &socket, peer, &ca, Some(512)).await;
        let held = pump_handshake(&server, &socket, peer, &mut client, &mut tls, true).await;
        assert!(tls.is_handshake_complete(), "client handshake finished");
        assert!(server.connections.read()[&peer].closing.is_none());

        // Revoked (and picked up) before the flight's last packet arrives
        corevpn_config::RevocationList::update(&server.config.revocation_list_path(), |l| {
            l.revoke("alice")
        })
        .unwrap();
        assert!(server.revocation.refresh());
        disconnect_revoked_sessions(&server).await;
        let refused = handle_control_packet(&server, &socket, peer, &held.unwrap()).await;
        assert!(
            refused
                .as_ref()
                .is_err_and(|e| e.to_string().contains("revoked during its handshake")),
            "{refused:?}"
        );
        let connections = server.connections.read();
        let conn = &connections[&peer];
        assert!(conn.closing.is_some(), "revoked client refused");
        assert!(conn.cert_identity.is_none());
    }

    #[tokio::test]
    async fn a_completed_oauth_login_restarts_the_idle_time() {
        let dir = tempfile::tempdir().unwrap();
        let (server, ca) = pq_test_server(dir.path()).await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = socket.local_addr().unwrap();
        let (mut client, mut tls) = start_client(&server, &socket, peer, &ca, None).await;
        pump_handshake(&server, &socket, peer, &mut client, &mut tls, false).await;
        // A session that waited 400 s for its user's login
        {
            let mut connections = server.connections.write();
            let conn = connections.get_mut(&peer).unwrap();
            conn.oauth_state = Some("state".to_string());
            conn.pending_push_reply = Some("PUSH_REPLY,ping 10".to_string());
            conn.last_activity = Instant::now() - Duration::from_secs(400);
        }
        server
            .pending_oauths
            .write()
            .insert("state".to_string(), PendingOAuth { peer_addr: peer });
        handle_auth_completed(
            &server,
            &socket,
            AuthCompleted {
                state: "state".to_string(),
                email: "alice@example.com".to_string(),
            },
        )
        .await
        .unwrap();
        assert!(server.connections.read()[&peer].oauth_state.is_none());
        cleanup_stale_connections(&server, Duration::from_secs(300)).await;
        assert!(
            server.connections.read().contains_key(&peer),
            "not dropped as idle right after logging in"
        );
    }

    #[tokio::test]
    async fn idle_cleanup_spares_sessions_waiting_for_oauth() {
        let dir = tempfile::tempdir().unwrap();
        let server = test_server(dir.path()).await;
        let idle = Instant::now() - Duration::from_secs(400);
        let add = |port: u16, oauth: bool| {
            let addr: SocketAddr = ([192, 0, 2, 8], port).into();
            let mut conn = Connection::new(addr, CipherSuite::default(), ConnectionId::new());
            conn.last_activity = idle;
            if oauth {
                conn.oauth_state = Some(format!("state-{port}"));
            }
            server.connections.write().insert(addr, conn);
            addr
        };
        let waiting = add(1, true);
        let silent = add(2, false);
        cleanup_stale_connections(&server, Duration::from_secs(300)).await;
        assert!(server.connections.read().contains_key(&waiting));
        assert!(!server.connections.read().contains_key(&silent));
    }

    #[tokio::test]
    async fn setup_deadline_spares_sessions_carrying_data() {
        let dir = tempfile::tempdir().unwrap();
        let server = test_server(dir.path()).await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let long_ago = Instant::now() - SETUP_WINDOW - Duration::from_secs(1);
        let add = |port: u16, state: ProtocolState| {
            let addr: SocketAddr = ([192, 0, 2, 7], port).into();
            let mut conn = Connection::new(addr, CipherSuite::default(), ConnectionId::new());
            conn.connected_at = long_ago;
            conn.protocol.set_state(state);
            server.connections.write().insert(addr, conn);
            addr
        };
        // Stuck in key exchange (e.g. an OAuth login never finished)
        let stuck = add(1, ProtocolState::KeyExchange);
        // Old sessions that carry data, including one renegotiating
        let established = add(2, ProtocolState::Established);
        let rekeying = add(3, ProtocolState::Rekeying);
        send_control_timers(&server, &socket).await;
        let map = server.connections.read();
        assert!(!map.contains_key(&stuck));
        assert!(map.contains_key(&established));
        assert!(map.contains_key(&rekeying));
    }

    #[tokio::test]
    async fn eviction_skips_sessions_whose_successor_would_take_their_place() {
        let dir = tempfile::tempdir().unwrap();
        let server = test_server(dir.path()).await;
        let silent = |port: u16, secs: u64| {
            let addr: SocketAddr = ([127, 0, 0, 1], port).into();
            let mut conn = Connection::new(addr, CipherSuite::default(), ConnectionId::new());
            conn.tls_admitted = true;
            conn.protocol.set_state(ProtocolState::Established);
            conn.last_activity = Instant::now() - SILENT_SESSION_LIMIT - Duration::from_secs(secs);
            conn
        };
        let mut map = HashMap::new();
        // The longest silent, but its restarted client's admitted successor
        // would take its place (freeing nothing)
        let mut restarted = silent(1, 50);
        let mut successor = silent(1, 0);
        successor.last_activity = Instant::now();
        restarted.successor = Some(Box::new(successor));
        map.insert(restarted.peer_addr, restarted);
        // Even longer silent, with an admitted successor since refused:
        // that successor still takes its place (and its count)
        let mut refused_restart = silent(4, 80);
        let mut refused = silent(4, 0);
        refused.last_activity = Instant::now();
        refused.closing = Some((Instant::now(), DisconnectReason::AuthFailure));
        refused_restart.successor = Some(Box::new(refused));
        map.insert(refused_restart.peer_addr, refused_restart);
        let other = silent(2, 10);
        let other_id = other.connection_id;
        map.insert(other.peer_addr, other);
        // Still live (within ping-restart)
        let mut live = silent(3, 0);
        live.last_activity = Instant::now() - SILENT_SESSION_LIMIT + Duration::from_secs(5);
        map.insert(live.peer_addr, live);

        let except: SocketAddr = ([127, 0, 0, 1], 9).into();
        let evicted = evict_silent_session(&server, &mut map, except).unwrap();
        assert_eq!(evicted.connection_id, other_id);
        assert!(evict_silent_session(&server, &mut map, except).is_none());
    }

    #[test]
    fn the_server_reads_a_repeated_revoked_name_once() {
        let list = FileRevocationCheck::parse(
            Path::new("revoked.json"),
            br#"{"revoked":[{"name":"alice","revoked_through_generation":0},
                {"name":"alice","revoked_through_generation":3}]}"#,
        )
        .unwrap();
        assert_eq!(list.revoked.len(), 1);
        assert_eq!(list.revoked[0].revoked_through_generation, 3);
    }

    #[cfg(unix)]
    #[test]
    fn the_ta_key_is_shared_with_its_group_without_following_links() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let key = dir.path().join("ta.key");
        assert!(!share_ta_key(&key, Some(0)), "absent");
        std::fs::write(&key, "key").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let group = std::fs::metadata(&key).unwrap().gid();
        // Not the service group (or none): kept private
        assert!(!share_ta_key(&key, None));
        assert!(!share_ta_key(&key, Some(group.wrapping_add(1))));
        assert_eq!(mode(&key), 0o600);
        assert!(share_ta_key(&key, Some(group)));
        assert_eq!(mode(&key), 0o640);
        assert!(share_ta_key(&key, Some(group)), "already shared");
        assert_eq!(mode(&key), 0o640);
        // (group-readable by another group is not shared with this one)
        assert!(!share_ta_key(&key, Some(group.wrapping_add(1))));

        let victim = dir.path().join("victim");
        std::fs::write(&victim, "x").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(!share_ta_key(&link, Some(group)));
        assert_eq!(mode(&victim), 0o600, "a symlink's target is untouched");
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_at_the_ca_key_path_does_not_hang_the_check() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("ca.key");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if !made.is_ok_and(|s| s.success()) {
            return; // no mkfifo here
        }
        assert!(!warn_if_ca_key_readable(&fifo));
    }

    #[test]
    fn a_readable_ca_key_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("ca.key");
        assert!(!warn_if_ca_key_readable(&key), "absent");
        std::fs::create_dir(&key).unwrap();
        assert!(!warn_if_ca_key_readable(&key), "a directory");
        std::fs::remove_dir(&key).unwrap();
        std::fs::write(&key, "key").unwrap();
        assert!(warn_if_ca_key_readable(&key));
    }

    #[tokio::test]
    async fn the_admitted_session_count_never_wraps() {
        let dir = tempfile::tempdir().unwrap();
        let server = test_server(dir.path()).await;
        let addr: SocketAddr = ([127, 0, 0, 1], 1).into();
        let mut conn = Connection::new(addr, CipherSuite::default(), ConnectionId::new());
        conn.tls_admitted = true;
        server.admitted_sessions.store(1, Ordering::Relaxed);
        server.release_connection(&conn);
        server.release_connection(&conn);
        assert_eq!(server.admitted_sessions.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn a_shared_address_passes_to_the_successor_and_is_released_once() {
        let dir = tempfile::tempdir().unwrap();
        let server = test_server(dir.path()).await;
        let free = server.address_pool.available_v4();
        let addr: SocketAddr = ([192, 0, 2, 9], 1).into();
        let with_shared_successor = || {
            let mut main = Connection::new(addr, CipherSuite::default(), ConnectionId::new());
            main.vpn_address = Some(server.address_pool.allocate().unwrap());
            let mut successor = Connection::new(addr, CipherSuite::default(), ConnectionId::new());
            successor.vpn_address = main.vpn_address;
            successor.shares_predecessor_address = true;
            main.successor = Some(Box::new(successor));
            main
        };

        // Dropping the successor alone leaves the address with the session
        let mut main = with_shared_successor();
        let successor = main.successor.take().unwrap();
        server.release_connection(&successor);
        assert_eq!(server.address_pool.available_v4(), free - 1);
        server.release_connection(&main);
        assert_eq!(server.address_pool.available_v4(), free);

        // Removing the session hands the address to the successor
        let main = with_shared_successor();
        let main_id = main.connection_id;
        let shared = main.vpn_address;
        server.connections.write().insert(addr, main);
        remove_connection_if(&server, &mut server.connections.write(), &addr, main_id).unwrap();
        {
            let map = server.connections.read();
            assert_eq!(map[&addr].vpn_address, shared);
            assert!(!map[&addr].shares_predecessor_address);
        }
        assert_eq!(server.address_pool.available_v4(), free - 1);
        let successor_id = server.connections.read()[&addr].connection_id;
        remove_connection_if(
            &server,
            &mut server.connections.write(),
            &addr,
            successor_id,
        )
        .unwrap();
        assert_eq!(server.address_pool.available_v4(), free);
    }

    #[test]
    fn clients_may_only_send_from_their_own_address() {
        let ours = corevpn_core::VpnAddress {
            ipv4: Some(Ipv4Addr::new(10, 8, 0, 2)),
            ipv6: None,
        };
        let mut packet = vec![0u8; 20];
        packet[0] = 0x45;
        packet[12..16].copy_from_slice(&[10, 8, 0, 2]);
        assert!(source_is_client_address(&packet, Some(&ours)));
        packet[12..16].copy_from_slice(&[10, 8, 0, 3]);
        assert!(!source_is_client_address(&packet, Some(&ours)));
        assert!(!source_is_client_address(&packet, None));
        // IPv6 without an assigned IPv6 address
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        assert!(!source_is_client_address(&v6, Some(&ours)));
    }

    #[test]
    fn file_revocation_check_sees_same_size_rewrites() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        let ca = corevpn_crypto::CertificateAuthority::new("CA", "Org", 30).unwrap();
        // "aaaa" and "bbbb" have the same length, so the file size and (on
        // coarse clocks) mtime can stay the same between the two writes.
        let cert = ca.issue_client_certificate("bbbb", None, 30).unwrap();
        let der = pem::parse(&cert.cert_pem).unwrap();
        let der = rustls::pki_types::CertificateDer::from(der.contents().to_vec());

        corevpn_config::RevocationList::update(&path, |l| l.revoke("aaaa")).unwrap();
        let check = FileRevocationCheck::load(path.clone()).unwrap();
        assert!(!check.is_revoked(&der));

        std::fs::write(
            &path,
            std::fs::read_to_string(&path)
                .unwrap()
                .replace("aaaa", "bbbb"),
        )
        .unwrap();
        // A certificate without a Common Name can never be revoked by name,
        // so it is refused
        let nameless = corevpn_crypto::CertificateIdentity {
            common_name: None,
            revocation_generation: 0,
        };
        assert!(check.is_identity_revoked(&nameless));

        // Handshakes use the cached list until the background refresh runs
        assert!(!check.is_revoked(&der));
        check.refresh();
        assert!(check.is_revoked(&der));

        // A damaged file keeps the last good list
        std::fs::write(&path, "{ not json").unwrap();
        check.refresh();
        assert!(check.is_revoked(&der));

        // So does a file that disappears or is emptied
        std::fs::remove_file(&path).unwrap();
        check.refresh();
        assert!(check.is_revoked(&der));
        std::fs::write(&path, "").unwrap();
        check.refresh();
        assert!(check.is_revoked(&der));
    }
}

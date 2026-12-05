//! TLS Integration for OpenVPN Control Channel
//!
//! Bridges rustls with the OpenVPN control channel transport.
//! Supports both server-side and client-side TLS connections.

use std::io::{ErrorKind, Read, Write};
use std::sync::Arc;

use std::sync::OnceLock;

use bytes::{Bytes, BytesMut};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::{ParsedCertificate, WebPkiClientVerifier};
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, SignatureScheme};

use crate::{ProtocolError, Result};

/// TLS 1.3 key exchange groups: every one includes ML-KEM (FIPS 203).
/// Hybrids come first; they stay secure if either half is broken, and
/// `X25519MLKEM768` is what OpenSSL 3.5+ clients offer by default.
static PQ_KX_GROUPS: &[&dyn rustls::crypto::SupportedKxGroup] = &[
    kx_group::X25519MLKEM768,
    kx_group::SECP256R1MLKEM768,
    kx_group::MLKEM1024,
    kx_group::MLKEM768,
];

/// TLS 1.3 cipher suites with 256-bit keys (128-bit security against Grover)
static PQ_CIPHER_SUITES: &[rustls::SupportedCipherSuite] = &[
    cipher_suite::TLS13_AES_256_GCM_SHA384,
    cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
];

/// Signature schemes for certificate chains and `CertificateVerify`:
/// ML-DSA (FIPS 204), plus Ed25519 for certificates issued before the
/// post-quantum migration.
static PQ_SIGNATURE_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: corevpn_crypto::ACCEPTED_SIGNATURE_ALGORITHMS,
    mapping: &[
        (SignatureScheme::ML_DSA_65, &[webpki::aws_lc_rs::ML_DSA_65]),
        (SignatureScheme::ML_DSA_87, &[webpki::aws_lc_rs::ML_DSA_87]),
        (SignatureScheme::ML_DSA_44, &[webpki::aws_lc_rs::ML_DSA_44]),
        (SignatureScheme::ED25519, &[webpki::aws_lc_rs::ED25519]),
    ],
};

/// The crypto provider for every CoreVPN TLS endpoint: TLS 1.3 only, ML-KEM
/// key exchange only, 256-bit AEADs only, ML-DSA/Ed25519 signatures only.
pub fn pq_crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            Arc::new(CryptoProvider {
                cipher_suites: PQ_CIPHER_SUITES.to_vec(),
                kx_groups: PQ_KX_GROUPS.to_vec(),
                signature_verification_algorithms: PQ_SIGNATURE_ALGORITHMS,
                ..aws_lc_rs::default_provider()
            })
        })
        .clone()
}

fn tls_err(e: impl std::fmt::Display) -> ProtocolError {
    ProtocolError::TlsError(e.to_string())
}

fn root_store(ca_certs: Vec<CertificateDer<'static>>) -> Result<Arc<rustls::RootCertStore>> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in ca_certs {
        roots
            .add(cert)
            .map_err(|e| tls_err(format!("Failed to add CA cert to root store: {e}")))?;
    }
    if roots.is_empty() {
        return Err(tls_err("no CA certificates configured"));
    }
    Ok(Arc::new(roots))
}

/// Builder for a [`ServerConfig`] using [`pq_crypto_provider`], for TLS
/// endpoints other than the VPN control channel (e.g. the OAuth callback).
pub fn pq_server_config_builder()
-> Result<rustls::ConfigBuilder<ServerConfig, rustls::WantsVerifier>> {
    ServerConfig::builder_with_provider(pq_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_err)
}

fn kx_group_name(group: Option<&'static dyn rustls::crypto::SupportedKxGroup>) -> Option<String> {
    group.map(|g| format!("{:?}", g.name()))
}

/// Feed all buffered TLS bytes to a rustls connection, processing as it
/// goes. rustls reads at most 4 KB per `read_tls` call, so one call per
/// batch would leave the rest of a large record (an ML-DSA certificate is
/// over 5 KB) stuck in `incoming`. Returns whether the handshake is done.
fn feed_tls<D>(conn: &mut rustls::ConnectionCommon<D>, incoming: &mut BytesMut) -> Result<bool> {
    // Bytes are only held back while received plaintext waits to be read:
    // far more means the peer keeps sending what is never consumed
    if incoming.len() > MAX_HELD_TLS {
        incoming.clear();
        return Err(ProtocolError::TlsError(
            "too much TLS data held back".to_string(),
        ));
    }
    while !incoming.is_empty() {
        let mut reader = &incoming[..];
        let n = match conn.read_tls(&mut reader) {
            // After the peer's close_notify rustls takes nothing more:
            // the connection is over (what follows would pile up)
            Ok(0) => {
                incoming.clear();
                return Err(ProtocolError::TlsError(
                    "TLS data after the peer closed the connection".to_string(),
                ));
            }
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::WouldBlock => 0,
            // Backpressure, not an error: rustls's received-plaintext buffer
            // is full ("received plaintext buffer full", ErrorKind::Other).
            // The rest stays in `incoming` until the plaintext is read.
            Err(_) if !conn.is_handshaking() && !conn.wants_read() => break,
            Err(e) => return Err(ProtocolError::TlsError(e.to_string())),
        };
        let _ = incoming.split_to(n);
        conn.process_new_packets()
            .map_err(|e| ProtocolError::TlsError(e.to_string()))?;
        if n == 0 {
            break;
        }
    }
    conn.process_new_packets()
        .map_err(|e| ProtocolError::TlsError(e.to_string()))?;
    Ok(!conn.is_handshaking())
}

/// Most TLS bytes held back (unread by rustls) before the peer is refused
const MAX_HELD_TLS: usize = 256 * 1024;

/// Read received plaintext (0 if none is buffered)
fn read_available<D>(conn: &mut rustls::ConnectionCommon<D>, buf: &mut [u8]) -> Result<usize> {
    match conn.reader().read(buf) {
        Ok(n) => Ok(n),
        Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(0),
        Err(e) => Err(ProtocolError::TlsError(e.to_string())),
    }
}

/// TLS handler for OpenVPN connections
pub struct TlsHandler {
    /// Rustls server connection
    conn: ServerConnection,
    /// Incoming data buffer (from control channel)
    incoming: BytesMut,
    /// Outgoing data buffer (to control channel)
    outgoing: BytesMut,
    /// Whether handshake is complete
    handshake_complete: bool,
}

impl TlsHandler {
    /// Create a new TLS handler with server configuration
    pub fn new(config: Arc<ServerConfig>) -> Result<Self> {
        let conn =
            ServerConnection::new(config).map_err(|e| ProtocolError::TlsError(e.to_string()))?;

        Ok(Self {
            conn,
            incoming: BytesMut::with_capacity(16384),
            outgoing: BytesMut::with_capacity(16384),
            handshake_complete: false,
        })
    }

    /// Process incoming TLS data from control channel
    pub fn process_incoming(&mut self, data: &[u8]) -> Result<()> {
        self.incoming.extend_from_slice(data);
        self.process_tls()
    }

    /// Process incoming TLS records (already extracted from control channel)
    pub fn process_tls_records(&mut self, records: Vec<Bytes>) -> Result<()> {
        for record in records {
            self.incoming.extend_from_slice(&record);
        }
        self.process_tls()
    }

    /// Internal TLS processing
    fn process_tls(&mut self) -> Result<()> {
        self.handshake_complete |= feed_tls(&mut self.conn, &mut self.incoming)?;
        Ok(())
    }

    /// Get data to send on control channel
    pub fn get_outgoing(&mut self) -> Result<Option<Bytes>> {
        self.outgoing.clear();

        match self.conn.write_tls(&mut VecWriter(&mut self.outgoing)) {
            Ok(0) => Ok(None),
            Ok(_) => Ok(Some(self.outgoing.clone().freeze())),
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(ProtocolError::TlsError(e.to_string())),
        }
    }

    /// Check if handshake is complete
    pub fn is_handshake_complete(&self) -> bool {
        self.handshake_complete
    }

    /// Check if we're still handshaking
    pub fn is_handshaking(&self) -> bool {
        self.conn.is_handshaking()
    }

    /// Check if there's data waiting to be written
    pub fn wants_write(&self) -> bool {
        self.conn.wants_write()
    }

    /// Read decrypted application data
    pub fn read_plaintext(&mut self, buf: &mut [u8]) -> Result<usize> {
        let mut n = read_available(&mut self.conn, buf)?;
        // Reading made room: feed TLS bytes held back by a full buffer
        if !self.incoming.is_empty() {
            feed_tls(&mut self.conn, &mut self.incoming)?;
            if n == 0 {
                n = read_available(&mut self.conn, buf)?;
            }
        }
        Ok(n)
    }

    /// Write plaintext data (will be encrypted)
    pub fn write_plaintext(&mut self, data: &[u8]) -> Result<usize> {
        let mut writer = self.conn.writer();
        match writer.write(data) {
            Ok(n) => Ok(n),
            Err(e) => Err(ProtocolError::TlsError(e.to_string())),
        }
    }

    /// Export keying material from the TLS session (RFC 5705)
    ///
    /// Used by OpenVPN for data channel key derivation with TLS 1.3.
    pub fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<()> {
        self.conn
            .export_keying_material(output, label, context)
            .map_err(|e| ProtocolError::TlsError(format!("EKM export failed: {}", e)))?;
        Ok(())
    }

    /// Get peer certificate if available
    pub fn peer_certificates(&self) -> Option<Vec<CertificateDer<'static>>> {
        self.conn
            .peer_certificates()
            .map(|certs| certs.iter().map(|c| c.clone().into_owned()).collect())
    }

    /// Get negotiated cipher suite name
    pub fn cipher_suite(&self) -> Option<&'static str> {
        self.conn
            .negotiated_cipher_suite()
            .map(|cs| cs.suite().as_str().unwrap_or("unknown"))
    }

    /// Get negotiated key exchange group name (always an ML-KEM group)
    pub fn key_exchange_group(&self) -> Option<String> {
        kx_group_name(self.conn.negotiated_key_exchange_group())
    }

    /// Get negotiated TLS protocol version
    pub fn protocol_version(&self) -> Option<&'static str> {
        self.conn.protocol_version().map(|v| match v {
            rustls::ProtocolVersion::TLSv1_0 => "TLS 1.0",
            rustls::ProtocolVersion::TLSv1_2 => "TLS 1.2",
            rustls::ProtocolVersion::TLSv1_3 => "TLS 1.3",
            _ => "unknown",
        })
    }
}

/// Helper to write to BytesMut
struct VecWriter<'a>(&'a mut BytesMut);

impl<'a> Write for VecWriter<'a> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Decides whether a verified client certificate has been revoked
pub trait RevocationCheck: std::fmt::Debug + Send + Sync {
    /// Return `true` to reject `end_entity`. Called only after its chain
    /// has been verified.
    fn is_revoked(&self, end_entity: &CertificateDer<'_>) -> bool;
}

/// Client certificate verifier: webpki chain verification, then a
/// [`RevocationCheck`].
#[derive(Debug)]
struct ClientVerifier {
    inner: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    revocation: Option<Arc<dyn RevocationCheck>>,
}

impl rustls::server::danger::ClientCertVerifier for ClientVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        if self
            .revocation
            .as_ref()
            .is_some_and(|r| r.is_revoked(end_entity))
        {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Revoked,
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Create the VPN control channel TLS server config
///
/// Uses [`pq_crypto_provider`] and requires every client to present a
/// certificate that chains to one of `client_ca_certs` (see
/// [`corevpn_crypto::client_trust_anchors`] for the pre-upgrade
/// compatibility anchor) and that `revocation` does not reject.
pub fn create_server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    client_ca_certs: Vec<CertificateDer<'static>>,
    revocation: Option<Arc<dyn RevocationCheck>>,
) -> Result<Arc<ServerConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    for ca in &client_ca_certs {
        roots
            .roots
            .extend(corevpn_crypto::client_trust_anchors(ca).map_err(tls_err)?);
    }
    if roots.is_empty() {
        return Err(tls_err("no CA certificates configured"));
    }

    let inner = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), pq_crypto_provider())
        .build()
        .map_err(tls_err)?;
    let client_verifier = Arc::new(ClientVerifier { inner, revocation });

    let mut config = pq_server_config_builder()?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(cert_chain, key)
        .map_err(tls_err)?;

    // No session resumption: a resumed session reuses the stored client
    // certificate without re-verifying it, so a revoked or expired client
    // could get back in with an old ticket. Every handshake is a full one.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;

    Ok(Arc::new(config))
}

/// Load certificate chain from PEM
pub fn load_certs_from_pem(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let mut certs = Vec::new();
    for cert in rustls_pemfile::certs(&mut pem.as_bytes()) {
        match cert {
            Ok(c) => certs.push(c),
            Err(e) => {
                return Err(ProtocolError::TlsError(format!(
                    "Failed to parse cert: {}",
                    e
                )));
            }
        }
    }
    Ok(certs)
}

/// Load private key from PEM
pub fn load_key_from_pem(pem: &str) -> Result<PrivateKeyDer<'static>> {
    // Try PKCS8 first, then RSA, then EC
    for item in rustls_pemfile::read_all(&mut pem.as_bytes()) {
        match item {
            Ok(rustls_pemfile::Item::Pkcs8Key(key)) => return Ok(PrivateKeyDer::Pkcs8(key)),
            Ok(rustls_pemfile::Item::Pkcs1Key(key)) => return Ok(PrivateKeyDer::Pkcs1(key)),
            Ok(rustls_pemfile::Item::Sec1Key(key)) => return Ok(PrivateKeyDer::Sec1(key)),
            _ => continue,
        }
    }
    Err(ProtocolError::TlsError(
        "No private key found in PEM".into(),
    ))
}

/// TLS client handler for OpenVPN connections (client-side)
pub struct TlsClientHandler {
    /// Rustls client connection
    conn: ClientConnection,
    /// Incoming data buffer (from control channel)
    incoming: BytesMut,
    /// Outgoing data buffer (to control channel)
    outgoing: BytesMut,
    /// Whether handshake is complete
    handshake_complete: bool,
}

impl TlsClientHandler {
    /// Create a new TLS client handler with client configuration
    pub fn new(config: Arc<ClientConfig>, server_name: ServerName<'static>) -> Result<Self> {
        let conn = ClientConnection::new(config, server_name)
            .map_err(|e| ProtocolError::TlsError(e.to_string()))?;

        Ok(Self {
            conn,
            incoming: BytesMut::with_capacity(16384),
            outgoing: BytesMut::with_capacity(16384),
            handshake_complete: false,
        })
    }

    /// Process incoming TLS data from control channel
    pub fn process_incoming(&mut self, data: &[u8]) -> Result<()> {
        self.incoming.extend_from_slice(data);
        self.process_tls()
    }

    /// Process incoming TLS records (already extracted from control channel)
    pub fn process_tls_records(&mut self, records: Vec<Bytes>) -> Result<()> {
        for record in records {
            self.incoming.extend_from_slice(&record);
        }
        self.process_tls()
    }

    /// Internal TLS processing
    fn process_tls(&mut self) -> Result<()> {
        self.handshake_complete |= feed_tls(&mut self.conn, &mut self.incoming)?;
        Ok(())
    }

    /// Get data to send on control channel
    pub fn get_outgoing(&mut self) -> Result<Option<Bytes>> {
        self.outgoing.clear();

        match self.conn.write_tls(&mut VecWriter(&mut self.outgoing)) {
            Ok(0) => Ok(None),
            Ok(_) => Ok(Some(self.outgoing.clone().freeze())),
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(ProtocolError::TlsError(e.to_string())),
        }
    }

    /// Check if handshake is complete
    pub fn is_handshake_complete(&self) -> bool {
        self.handshake_complete
    }

    /// Check if we're still handshaking
    pub fn is_handshaking(&self) -> bool {
        self.conn.is_handshaking()
    }

    /// Check if there's data waiting to be written
    pub fn wants_write(&self) -> bool {
        self.conn.wants_write()
    }

    /// Read decrypted application data
    pub fn read_plaintext(&mut self, buf: &mut [u8]) -> Result<usize> {
        let mut n = read_available(&mut self.conn, buf)?;
        // Reading made room: feed TLS bytes held back by a full buffer
        if !self.incoming.is_empty() {
            feed_tls(&mut self.conn, &mut self.incoming)?;
            if n == 0 {
                n = read_available(&mut self.conn, buf)?;
            }
        }
        Ok(n)
    }

    /// Write plaintext data (will be encrypted)
    pub fn write_plaintext(&mut self, data: &[u8]) -> Result<usize> {
        let mut writer = self.conn.writer();
        match writer.write(data) {
            Ok(n) => Ok(n),
            Err(e) => Err(ProtocolError::TlsError(e.to_string())),
        }
    }

    /// Export keying material from the TLS session (RFC 5705)
    pub fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: Option<&[u8]>,
    ) -> Result<()> {
        self.conn
            .export_keying_material(output, label, context)
            .map_err(|e| ProtocolError::TlsError(format!("EKM export failed: {}", e)))?;
        Ok(())
    }

    /// Get negotiated cipher suite name
    pub fn cipher_suite(&self) -> Option<&'static str> {
        self.conn
            .negotiated_cipher_suite()
            .map(|cs| cs.suite().as_str().unwrap_or("unknown"))
    }

    /// Get negotiated key exchange group name (always an ML-KEM group)
    pub fn key_exchange_group(&self) -> Option<String> {
        kx_group_name(self.conn.negotiated_key_exchange_group())
    }

    /// Get negotiated TLS protocol version
    pub fn protocol_version(&self) -> Option<&'static str> {
        self.conn.protocol_version().map(|v| match v {
            rustls::ProtocolVersion::TLSv1_0 => "TLS 1.0",
            rustls::ProtocolVersion::TLSv1_2 => "TLS 1.2",
            rustls::ProtocolVersion::TLSv1_3 => "TLS 1.3",
            _ => "unknown",
        })
    }
}

/// Server certificate verifier for the VPN control channel.
///
/// Verifies the chain to the configured CA and the TLS 1.3 handshake
/// signature, restricted to [`pq_crypto_provider`]'s signature algorithms.
/// The server name is not checked (OpenVPN pins the CA instead), and the
/// serverAuth EKU is required only if the certificate has an EKU extension,
/// so a client certificate from the same CA cannot pose as the server.
#[derive(Debug)]
struct CoreVpnServerVerifier {
    roots: Arc<rustls::RootCertStore>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for CoreVpnServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let cert = ParsedCertificate::try_from(end_entity)?;
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &cert,
            &self.roots,
            intermediates,
            now,
            self.algorithms.all,
        )?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        // Unreachable: the config only enables TLS 1.3.
        Err(rustls::Error::General("TLS 1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Create TLS client config for connecting to a CoreVPN server.
///
/// Uses [`pq_crypto_provider`] and verifies the server against `ca_certs`
/// (chain and handshake signature; the server name is not checked).
/// Optionally presents a client certificate for mutual TLS.
pub fn create_client_config(
    ca_certs: Vec<CertificateDer<'static>>,
    client_cert: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<Arc<ClientConfig>> {
    let provider = pq_crypto_provider();
    let verifier = Arc::new(CoreVpnServerVerifier {
        roots: root_store(ca_certs)?,
        algorithms: provider.signature_verification_algorithms,
    });

    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(tls_err)?
        .dangerous()
        .with_custom_certificate_verifier(verifier);

    let config = match client_cert {
        Some((cert_chain, key)) => builder
            .with_client_auth_cert(cert_chain, key)
            .map_err(tls_err)?,
        None => builder.with_no_client_auth(),
    };

    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use corevpn_crypto::CertificateAuthority;

    struct Pki {
        ca: Vec<CertificateDer<'static>>,
        server: (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>),
        client: (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>),
    }

    fn chain_and_key(
        cert: &corevpn_crypto::Certificate,
    ) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        (
            load_certs_from_pem(&cert.cert_pem).unwrap(),
            load_key_from_pem(&cert.key_pem).unwrap(),
        )
    }

    fn pki_from(ca: &CertificateAuthority) -> Pki {
        let server = ca
            .issue_server_certificate("vpn.example.com", &["vpn.example.com".into()], &[], 30)
            .unwrap();
        let client = ca.issue_client_certificate("alice", None, 30).unwrap();
        Pki {
            ca: load_certs_from_pem(ca.certificate_pem()).unwrap(),
            server: chain_and_key(&server),
            client: chain_and_key(&client),
        }
    }

    fn new_pki() -> Pki {
        pki_from(&CertificateAuthority::new("Test CA", "CoreVPN", 30).unwrap())
    }

    fn server_config(pki: &Pki) -> Arc<ServerConfig> {
        create_server_config(
            pki.server.0.clone(),
            pki.server.1.clone_key(),
            pki.ca.clone(),
            None,
        )
        .unwrap()
    }

    fn client_config(pki: &Pki) -> Arc<ClientConfig> {
        create_client_config(
            pki.ca.clone(),
            Some((pki.client.0.clone(), pki.client.1.clone_key())),
        )
        .unwrap()
    }

    /// Drive a handshake over in-memory buffers until it completes or fails
    fn handshake(
        client: Arc<ClientConfig>,
        server: Arc<ServerConfig>,
    ) -> std::result::Result<(ClientConnection, ServerConnection), rustls::Error> {
        let name = ServerName::try_from("corevpn").unwrap();
        let mut client = ClientConnection::new(client, name)?;
        let mut server = ServerConnection::new(server)?;
        for _ in 0..20 {
            let mut buf = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            let mut rd = &buf[..];
            while !rd.is_empty() {
                server.read_tls(&mut rd).unwrap();
            }
            server.process_new_packets()?;

            let mut buf = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut buf).unwrap();
            }
            let mut rd = &buf[..];
            while !rd.is_empty() {
                client.read_tls(&mut rd).unwrap();
            }
            client.process_new_packets()?;

            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok((client, server));
            }
        }
        panic!("handshake did not finish");
    }

    /// Queue a TLS handler's output as control packets
    fn drain_tls(
        session: &mut crate::ProtocolSession,
        mut next: impl FnMut() -> Option<Bytes>,
        out: &mut Vec<Bytes>,
        saw_queue: &mut bool,
    ) {
        while let Some(data) = next() {
            out.extend(session.create_control_packets(data).unwrap());
            *saw_queue |= session.has_queued_control_data();
        }
    }

    /// Flush what a session may send after processing a batch of packets
    fn flush_session(session: &mut crate::ProtocolSession, out: &mut Vec<Bytes>) {
        out.extend(session.take_queued_control_packets().unwrap());
        if session.should_send_ack() {
            out.extend(session.create_ack_packet());
        }
    }

    /// An ML-DSA handshake flight is larger than the control channel's
    /// send window (8 packets of 1100 bytes); it must still complete over
    /// the OpenVPN control-packet layer, without retransmit stalls.
    #[test]
    fn pq_handshake_completes_through_control_channel() {
        control_channel_handshake(false);
    }

    /// Packets of a multi-packet flight arriving out of order must be
    /// reassembled, not dropped
    #[test]
    fn pq_handshake_survives_reordered_control_packets() {
        control_channel_handshake(true);
    }

    fn control_channel_handshake(reverse_batches: bool) {
        use crate::{ProcessedPacket, ProtocolSession};
        let order = |mut batch: Vec<Bytes>| {
            if reverse_batches {
                batch.reverse();
            }
            batch
        };

        let pki = new_pki();
        let suite = corevpn_crypto::CipherSuite::default();
        let mut server = ProtocolSession::new_server(suite);
        let mut client = ProtocolSession::new_client(suite);
        let mut server_tls = TlsHandler::new(server_config(&pki)).unwrap();
        let mut client_tls = TlsClientHandler::new(
            client_config(&pki),
            ServerName::try_from("corevpn").unwrap(),
        )
        .unwrap();

        let mut to_server = vec![client.create_hard_reset_client().unwrap()];
        let mut to_client = Vec::new();
        let (mut server_queued, mut client_queued) = (false, false);

        for _ in 0..200 {
            for pkt in order(std::mem::take(&mut to_server)) {
                match server.process_packet(&pkt).unwrap() {
                    ProcessedPacket::HardReset { .. } => {
                        to_client.push(server.create_hard_reset_response().unwrap());
                    }
                    ProcessedPacket::TlsData(records) => {
                        server_tls.process_tls_records(records).unwrap();
                        drain_tls(
                            &mut server,
                            || server_tls.get_outgoing().unwrap(),
                            &mut to_client,
                            &mut server_queued,
                        );
                    }
                    _ => {}
                }
            }
            flush_session(&mut server, &mut to_client);

            for pkt in order(std::mem::take(&mut to_client)) {
                match client.process_packet(&pkt).unwrap() {
                    ProcessedPacket::HardResetAck => drain_tls(
                        &mut client,
                        || client_tls.get_outgoing().unwrap(),
                        &mut to_server,
                        &mut client_queued,
                    ),
                    ProcessedPacket::TlsData(records) => {
                        client_tls.process_tls_records(records).unwrap();
                        drain_tls(
                            &mut client,
                            || client_tls.get_outgoing().unwrap(),
                            &mut to_server,
                            &mut client_queued,
                        );
                    }
                    _ => {}
                }
            }
            flush_session(&mut client, &mut to_server);

            if server_tls.is_handshake_complete() && client_tls.is_handshake_complete() {
                assert!(server_queued, "server flight should exceed one send window");
                assert!(client_queued, "client flight should exceed one send window");
                assert!(server.get_retransmits().is_empty());
                return;
            }
        }
        panic!("handshake over the control channel did not finish");
    }

    #[test]
    fn pq_handshake_uses_ml_kem_and_256_bit_cipher() {
        let pki = new_pki();
        let (client, server) = handshake(client_config(&pki), server_config(&pki)).unwrap();

        assert_eq!(
            server.negotiated_key_exchange_group().unwrap().name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            client.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        let suite = server.negotiated_cipher_suite().unwrap().suite();
        assert!(matches!(
            suite,
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
                | rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        ));
        assert!(server.peer_certificates().is_some());
    }

    /// TLS data after the peer's close_notify (which rustls no longer
    /// consumes) ends the connection instead of piling up
    #[test]
    fn tls_data_after_close_notify_is_refused_not_kept() {
        let pki = new_pki();
        let name = ServerName::try_from("corevpn").unwrap();
        let mut client = ClientConnection::new(client_config(&pki), name).unwrap();
        let mut server = TlsHandler::new(server_config(&pki)).unwrap();
        for _ in 0..20 {
            let mut buf = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            server.process_incoming(&buf).unwrap();
            while let Some(out) = server.get_outgoing().unwrap() {
                let mut rd = &out[..];
                while !rd.is_empty() {
                    client.read_tls(&mut rd).unwrap();
                }
                client.process_new_packets().unwrap();
            }
            if !client.is_handshaking() && server.is_handshake_complete() {
                break;
            }
        }
        assert!(server.is_handshake_complete());
        client.send_close_notify();
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).unwrap();
        }
        server.process_incoming(&buf).unwrap();
        // Anything after it is refused and dropped
        let record = [0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5];
        assert!(server.process_incoming(&record).is_err());
        assert!(server.incoming.is_empty());
    }

    /// More plaintext than rustls buffers (16 KB) arriving before the
    /// server reads it is held back, not a TLS failure
    #[test]
    fn unread_plaintext_applies_backpressure() {
        let pki = new_pki();
        let name = ServerName::try_from("corevpn").unwrap();
        let mut client = ClientConnection::new(client_config(&pki), name).unwrap();
        let mut server = TlsHandler::new(server_config(&pki)).unwrap();
        let to_server = |client: &mut ClientConnection, server: &mut TlsHandler| {
            let mut buf = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut buf).unwrap();
            }
            server.process_incoming(&buf)
        };
        for _ in 0..20 {
            to_server(&mut client, &mut server).unwrap();
            while let Some(out) = server.get_outgoing().unwrap() {
                let mut rd = &out[..];
                while !rd.is_empty() {
                    client.read_tls(&mut rd).unwrap();
                }
                client.process_new_packets().unwrap();
            }
            if !client.is_handshaking() && server.is_handshake_complete() {
                break;
            }
        }
        assert!(server.is_handshake_complete());

        let sent = vec![b'x'; 40 * 1024];
        client.writer().write_all(&sent).unwrap();
        to_server(&mut client, &mut server).unwrap();

        let mut received = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = server.read_plaintext(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
        }
        assert_eq!(received, sent);
    }

    #[test]
    fn pure_ml_kem_client_is_accepted() {
        let pki = new_pki();
        let provider = CryptoProvider {
            kx_groups: vec![kx_group::MLKEM1024],
            ..(*pq_crypto_provider()).clone()
        };
        let verifier = Arc::new(CoreVpnServerVerifier {
            roots: root_store(pki.ca.clone()).unwrap(),
            algorithms: PQ_SIGNATURE_ALGORITHMS,
        });
        let client = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(pki.client.0.clone(), pki.client.1.clone_key())
            .unwrap();

        let (_, server) = handshake(Arc::new(client), server_config(&pki)).unwrap();
        assert_eq!(
            server.negotiated_key_exchange_group().unwrap().name(),
            rustls::NamedGroup::MLKEM1024
        );
    }

    #[test]
    fn classical_key_exchange_is_refused() {
        let pki = new_pki();
        let classical = CryptoProvider {
            kx_groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
            ..aws_lc_rs::default_provider()
        };
        let client = ClientConfig::builder_with_provider(Arc::new(classical))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(CoreVpnServerVerifier {
                roots: root_store(pki.ca.clone()).unwrap(),
                algorithms: PQ_SIGNATURE_ALGORITHMS,
            }))
            .with_client_auth_cert(pki.client.0.clone(), pki.client.1.clone_key())
            .unwrap();

        let err = handshake(Arc::new(client), server_config(&pki)).unwrap_err();
        assert_eq!(
            err,
            rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoKxGroupsInCommon)
        );
    }

    #[test]
    fn client_rejects_server_from_another_ca() {
        let pki = new_pki();
        let other = new_pki();
        // The client trusts `other`'s CA; the server presents `pki`'s cert.
        let client = create_client_config(
            other.ca.clone(),
            Some((other.client.0.clone(), other.client.1.clone_key())),
        )
        .unwrap();
        let err = handshake(client, server_config(&pki)).unwrap_err();
        assert!(
            matches!(err, rustls::Error::InvalidCertificate(_)),
            "{err:?}"
        );
    }

    #[test]
    fn client_certificate_cannot_pose_as_server() {
        let pki = new_pki();
        let server = create_server_config(
            pki.client.0.clone(),
            pki.client.1.clone_key(),
            pki.ca.clone(),
            None,
        )
        .unwrap();
        let err = handshake(client_config(&pki), server).unwrap_err();
        assert!(
            matches!(
                err,
                rustls::Error::InvalidCertificate(
                    rustls::CertificateError::InvalidPurposeContext { .. }
                )
            ),
            "{err:?}"
        );
    }

    #[test]
    fn server_requires_client_certificate() {
        let pki = new_pki();
        let anonymous = create_client_config(pki.ca.clone(), None).unwrap();
        let err = handshake(anonymous, server_config(&pki)).unwrap_err();
        assert_eq!(err, rustls::Error::NoCertificatesPresented);
    }

    #[test]
    fn server_rejects_client_from_another_ca() {
        let pki = new_pki();
        let other = new_pki();
        let client = create_client_config(
            pki.ca.clone(),
            Some((other.client.0.clone(), other.client.1.clone_key())),
        )
        .unwrap();
        let err = handshake(client, server_config(&pki)).unwrap_err();
        assert!(
            matches!(err, rustls::Error::InvalidCertificate(_)),
            "{err:?}"
        );
    }

    /// Run `openssl s_client` (OpenVPN's TLS stack) against the server config
    /// with the given `-groups`, returning its combined output, or `None` if
    /// OpenSSL 3.5+ is not installed.
    fn openssl_s_client(
        pki: &Pki,
        client: &corevpn_crypto::Certificate,
        ca_pem: &str,
        groups: &str,
    ) -> Option<String> {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        let version = Command::new("openssl").arg("version").output().ok()?;
        let version = String::from_utf8_lossy(&version.stdout).to_string();
        if !version.starts_with("OpenSSL ") {
            eprintln!("skipping: {version} is not OpenSSL");
            return None;
        }
        let mut nums = version
            .split_whitespace()
            .nth(1)?
            .split('.')
            .map(|n| n.parse::<u32>().unwrap_or(0));
        if (nums.next()?, nums.next()?) < (3, 5) {
            eprintln!("skipping: {version} lacks ML-KEM/ML-DSA");
            return None;
        }

        let dir = std::env::temp_dir().join(format!(
            "corevpn-pq-interop-{}-{}",
            std::process::id(),
            groups.len()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ca.pem"), ca_pem).unwrap();
        std::fs::write(dir.join("client.pem"), &client.cert_pem).unwrap();
        std::fs::write(dir.join("client.key"), &client.key_pem).unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = server_config(pki);
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            // Give up if s_client never connects (e.g. it rejects an option)
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            let mut tcp = loop {
                match listener.accept() {
                    Ok((tcp, _)) => break tcp,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() > deadline {
                            return;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    Err(_) => return,
                }
            };
            tcp.set_nonblocking(false).unwrap();
            tcp.set_read_timeout(Some(std::time::Duration::from_secs(20)))
                .unwrap();
            let mut conn = ServerConnection::new(config).unwrap();
            while conn.is_handshaking() {
                if conn.complete_io(&mut tcp).is_err() {
                    return;
                }
            }
            let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
            let _ = tls.write_all(b"pq-ok\n");
            let _ = tls.flush();
            conn.send_close_notify();
            let _ = conn.complete_io(&mut tcp);
        });

        let output = Command::new("openssl")
            .args([
                "s_client",
                "-connect",
                &format!("127.0.0.1:{port}"),
                "-tls1_3",
            ])
            .args(["-groups", groups])
            .args(["-ciphersuites", OVPN_TLS_CIPHERSUITES])
            .arg("-CAfile")
            .arg(dir.join("ca.pem"))
            .arg("-cert")
            .arg(dir.join("client.pem"))
            .arg("-key")
            .arg(dir.join("client.key"))
            .args(["-verify_return_error", "-ign_eof"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let _ = server.join();
        let _ = std::fs::remove_dir_all(&dir);
        Some(format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ))
    }

    // Kept in step with corevpn_config::client::PQ_TLS_* (which the .ovpn uses);
    // corevpn-config is not a dependency of this crate.
    const OVPN_TLS_GROUPS: &str = "X25519MLKEM768:SecP256r1MLKEM768:MLKEM1024:MLKEM768";
    const OVPN_TLS_CIPHERSUITES: &str = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";

    #[test]
    fn openssl_client_interoperates_with_ml_kem_and_ml_dsa() {
        let ca = CertificateAuthority::new("Interop CA", "CoreVPN", 30).unwrap();
        let pki = pki_from(&ca);
        let client = ca.issue_client_certificate("openssl", None, 30).unwrap();
        let Some(out) = openssl_s_client(&pki, &client, ca.certificate_pem(), OVPN_TLS_GROUPS)
        else {
            return;
        };
        assert!(out.contains("pq-ok"), "{out}");
        assert!(out.contains("Verify return code: 0 (ok)"), "{out}");
        assert!(out.contains("X25519MLKEM768"), "{out}");
        assert!(
            out.contains("mldsa65") || out.contains("ML-DSA-65"),
            "{out}"
        );
    }

    #[test]
    fn openssl_client_without_ml_kem_is_refused() {
        let ca = CertificateAuthority::new("Interop CA", "CoreVPN", 30).unwrap();
        let pki = pki_from(&ca);
        let client = ca.issue_client_certificate("openssl", None, 30).unwrap();
        let Some(out) = openssl_s_client(&pki, &client, ca.certificate_pem(), "X25519:P-256")
        else {
            return;
        };
        assert!(!out.contains("pq-ok"), "{out}");
    }

    #[derive(Debug)]
    struct RevokeCn(&'static str);

    impl RevocationCheck for RevokeCn {
        fn is_revoked(&self, end_entity: &CertificateDer<'_>) -> bool {
            corevpn_crypto::CertificateIdentity::from_der(end_entity)
                .unwrap()
                .common_name
                .as_deref()
                == Some(self.0)
        }
    }

    /// Revokes everyone once switched on
    #[derive(Debug, Default)]
    struct RevokeWhenOn(std::sync::atomic::AtomicBool);

    impl RevocationCheck for RevokeWhenOn {
        fn is_revoked(&self, _: &CertificateDer<'_>) -> bool {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[test]
    fn session_resumption_cannot_bypass_revocation() {
        let pki = new_pki();
        let check = Arc::new(RevokeWhenOn::default());
        let server = create_server_config(
            pki.server.0.clone(),
            pki.server.1.clone_key(),
            pki.ca.clone(),
            Some(check.clone()),
        )
        .unwrap();
        // One client config: rustls clients cache tickets per config and
        // offer them on the next connection.
        let client = client_config(&pki);

        let (_, first) = handshake(client.clone(), server.clone()).unwrap();
        assert_eq!(first.handshake_kind(), Some(rustls::HandshakeKind::Full));

        check.0.store(true, std::sync::atomic::Ordering::SeqCst);
        let err = handshake(client, server).unwrap_err();
        assert_eq!(
            err,
            rustls::Error::InvalidCertificate(rustls::CertificateError::Revoked)
        );
    }

    #[test]
    fn revoked_client_is_refused_and_others_are_not() {
        let pki = new_pki(); // client CN is "alice"
        let with = |check: RevokeCn| {
            create_server_config(
                pki.server.0.clone(),
                pki.server.1.clone_key(),
                pki.ca.clone(),
                Some(Arc::new(check)),
            )
            .unwrap()
        };

        let err = handshake(client_config(&pki), with(RevokeCn("alice"))).unwrap_err();
        assert_eq!(
            err,
            rustls::Error::InvalidCertificate(rustls::CertificateError::Revoked)
        );
        handshake(client_config(&pki), with(RevokeCn("bob"))).unwrap();
    }

    /// After refusing a revoked client, the server handler still has the
    /// TLS alert to send, so the client learns why instead of timing out
    #[test]
    fn revoked_client_receives_an_alert() {
        let pki = new_pki(); // client CN is "alice"
        let server_config = create_server_config(
            pki.server.0.clone(),
            pki.server.1.clone_key(),
            pki.ca.clone(),
            Some(Arc::new(RevokeCn("alice"))),
        )
        .unwrap();
        let mut server = TlsHandler::new(server_config).unwrap();
        let mut client = TlsClientHandler::new(
            client_config(&pki),
            ServerName::try_from("corevpn").unwrap(),
        )
        .unwrap();

        for _ in 0..10 {
            while let Some(data) = client.get_outgoing().unwrap() {
                if let Err(e) = server.process_incoming(&data) {
                    assert!(e.to_string().contains("Revoked"), "{e}");
                    let alert = server.get_outgoing().unwrap().expect("alert queued");
                    let err = client.process_incoming(&alert).unwrap_err();
                    assert!(err.to_string().contains("CertificateRevoked"), "{err}");
                    return;
                }
            }
            while let Some(data) = server.get_outgoing().unwrap() {
                client.process_incoming(&data).unwrap();
            }
        }
        panic!("server never refused the revoked client");
    }

    fn classical_ca(alg: &'static rcgen::SignatureAlgorithm) -> CertificateAuthority {
        let (cert, key) = classical_ca_pem(alg);
        CertificateAuthority::from_pem(&cert, &key).unwrap()
    }

    /// A PKI whose CA has a classical key, built directly with rcgen (as
    /// CertificateAuthority refuses such a key), issuing ML-DSA leaves
    fn classical_ca_unchecked(alg: &'static rcgen::SignatureAlgorithm) -> Pki {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair, KeyUsagePurpose,
        };
        let ca_key = KeyPair::generate_for(alg).unwrap();
        let mut ca_params = CertificateParams::new(vec![]).unwrap();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Legacy CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        let leaf = |name: &str, purpose: ExtendedKeyUsagePurpose| {
            let key = KeyPair::generate_for(corevpn_crypto::ISSUANCE_ALGORITHM).unwrap();
            let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
            params.distinguished_name.push(DnType::CommonName, name);
            params.extended_key_usages = vec![purpose];
            let cert = params.signed_by(&key, &issuer).unwrap();
            (
                vec![cert.der().clone()],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
        };
        Pki {
            ca: vec![ca_cert.der().clone()],
            server: leaf("vpn.example.com", ExtendedKeyUsagePurpose::ServerAuth),
            client: leaf("alice", ExtendedKeyUsagePurpose::ClientAuth),
        }
    }

    fn classical_ca_pem(alg: &'static rcgen::SignatureAlgorithm) -> (String, String) {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
        let key = KeyPair::generate_for(alg).unwrap();
        let mut params = CertificateParams::new(vec![]).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "Legacy CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    #[test]
    fn legacy_ed25519_ca_is_accepted_during_migration() {
        let pki = pki_from(&classical_ca(&rcgen::PKCS_ED25519));
        handshake(client_config(&pki), server_config(&pki)).unwrap();
    }

    #[test]
    fn ecdsa_ca_is_refused() {
        // Refused when loaded, so it never issues certificates that TLS
        // (which accepts only ML-DSA and Ed25519 signatures) would refuse
        let (cert, key) = classical_ca_pem(&rcgen::PKCS_ECDSA_P256_SHA256);
        let Err(err) = CertificateAuthority::from_pem(&cert, &key) else {
            panic!("an ECDSA CA was accepted");
        };
        assert!(err.to_string().contains("unsupported CA key"), "{err}");
    }

    #[test]
    fn ecdsa_signed_chains_are_refused() {
        // An ECDSA CA (built directly, as from_pem refuses it) signing an
        // ML-DSA leaf: the chain signature is refused
        let pki = classical_ca_unchecked(&rcgen::PKCS_ECDSA_P256_SHA256);
        let err = handshake(client_config(&pki), server_config(&pki)).unwrap_err();
        // ML-DSA leaf signed by an ECDSA CA: the chain signature is refused.
        assert!(
            matches!(err, rustls::Error::InvalidCertificate(_)),
            "{err:?}"
        );
    }
}

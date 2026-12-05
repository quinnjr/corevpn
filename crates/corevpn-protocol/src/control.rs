//! Control Channel Message Types

use std::net::Ipv4Addr;

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::{ProtocolError, Result};

/// Validate that a string is a valid IPv4 address
fn validate_ipv4(s: &str) -> Result<()> {
    s.parse::<Ipv4Addr>()
        .map_err(|_| ProtocolError::InvalidPacket(format!("invalid IPv4 address: {}", s)))?;
    Ok(())
}

/// Control channel message types
#[derive(Debug, Clone)]
pub enum ControlMessage {
    /// TLS data (wrapped in control channel)
    TlsData(Bytes),
    /// Push request from client
    PushRequest,
    /// Push reply from server
    PushReply(PushReply),
    /// Authentication data
    Auth(AuthMessage),
    /// Info message (version, etc.)
    Info(String),
    /// Exit/shutdown
    Exit,
}

/// Control packet for the reliable transport layer
#[derive(Debug, Clone)]
pub struct ControlPacket {
    /// Packet ID for reliability
    pub packet_id: u32,
    /// Message content
    pub message: ControlMessage,
}

impl ControlPacket {
    /// Create a new control packet
    pub fn new(packet_id: u32, message: ControlMessage) -> Self {
        Self { packet_id, message }
    }
}

/// Push reply containing VPN configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushReply {
    /// Routes to push
    pub routes: Vec<PushRoute>,
    /// IPv4 address and netmask
    pub ifconfig: Option<(String, String)>,
    /// IPv6 address
    pub ifconfig_ipv6: Option<String>,
    /// DNS servers
    pub dns: Vec<String>,
    /// Search domains
    pub dns_search: Vec<String>,
    /// Redirect gateway (full tunnel)
    pub redirect_gateway: bool,
    /// Route gateway (VPN gateway IP for redirect-gateway)
    pub route_gateway: Option<String>,
    /// Topology type
    pub topology: Topology,
    /// Ping interval
    pub ping: u32,
    /// Ping restart timeout
    pub ping_restart: u32,
    /// Additional options
    pub options: Vec<String>,
}

impl Default for PushReply {
    fn default() -> Self {
        Self {
            routes: vec![],
            ifconfig: None,
            ifconfig_ipv6: None,
            dns: vec![],
            dns_search: vec![],
            redirect_gateway: false,
            route_gateway: None,
            topology: Topology::Subnet,
            ping: 10,
            ping_restart: 60,
            options: vec![],
        }
    }
}

impl PushReply {
    /// Encode as OpenVPN push reply string
    pub fn encode(&self) -> String {
        let mut parts = vec!["PUSH_REPLY".to_string()];

        // Topology
        parts.push(format!("topology {}", self.topology.as_str()));

        // ifconfig
        if let Some((ip, mask)) = &self.ifconfig {
            parts.push(format!("ifconfig {} {}", ip, mask));
        }

        // ifconfig-ipv6
        if let Some(ipv6) = &self.ifconfig_ipv6 {
            parts.push(format!("ifconfig-ipv6 {}", ipv6));
        }

        // Routes
        for route in &self.routes {
            parts.push(route.encode());
        }

        // Route gateway (must come before redirect-gateway)
        if let Some(gw) = &self.route_gateway {
            parts.push(format!("route-gateway {}", gw));
        }

        // Redirect gateway
        if self.redirect_gateway {
            parts.push("redirect-gateway def1".to_string());
        }

        // DNS
        for dns in &self.dns {
            parts.push(format!("dhcp-option DNS {}", dns));
        }

        // DNS search domains
        for domain in &self.dns_search {
            parts.push(format!("dhcp-option DOMAIN {}", domain));
        }

        // Ping settings
        parts.push(format!("ping {}", self.ping));
        parts.push(format!("ping-restart {}", self.ping_restart));

        // Additional options
        for opt in &self.options {
            parts.push(opt.clone());
        }

        parts.join(",")
    }

    /// Parse from OpenVPN push reply string
    pub fn parse(s: &str) -> Result<Self> {
        let mut reply = Self::default();

        // Remove PUSH_REPLY prefix if present
        let s = s.strip_prefix("PUSH_REPLY,").unwrap_or(s);

        for part in s.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }

            let mut tokens = part.split_whitespace();
            match tokens.next() {
                Some("topology") => {
                    if let Some(topo) = tokens.next() {
                        reply.topology = Topology::parse(topo);
                    }
                }
                Some("ifconfig") => {
                    let ip = tokens.next().unwrap_or("").to_string();
                    let mask = tokens.next().unwrap_or("").to_string();
                    reply.ifconfig = Some((ip, mask));
                }
                Some("ifconfig-ipv6") => {
                    if let Some(ipv6) = tokens.next() {
                        reply.ifconfig_ipv6 = Some(ipv6.to_string());
                    }
                }
                Some("route") => {
                    if let Ok(route) = PushRoute::parse(part) {
                        reply.routes.push(route);
                    }
                }
                Some("route-gateway") => {
                    if let Some(gw) = tokens.next() {
                        reply.route_gateway = Some(gw.to_string());
                    }
                }
                Some("redirect-gateway") => {
                    reply.redirect_gateway = true;
                }
                Some("dhcp-option") => match tokens.next() {
                    Some("DNS") => {
                        if let Some(dns) = tokens.next() {
                            reply.dns.push(dns.to_string());
                        }
                    }
                    Some("DOMAIN") => {
                        if let Some(domain) = tokens.next() {
                            reply.dns_search.push(domain.to_string());
                        }
                    }
                    _ => {}
                },
                Some("ping") => {
                    if let Some(Ok(p)) = tokens.next().map(|s| s.parse()) {
                        reply.ping = p;
                    }
                }
                Some("ping-restart") => {
                    if let Some(Ok(p)) = tokens.next().map(|s| s.parse()) {
                        reply.ping_restart = p;
                    }
                }
                _ => {
                    reply.options.push(part.to_string());
                }
            }
        }

        Ok(reply)
    }
}

/// Route to push to client
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushRoute {
    /// Network address
    pub network: String,
    /// Netmask
    pub netmask: String,
    /// Gateway (optional, vpn_gateway used if not set)
    pub gateway: Option<String>,
    /// Metric
    pub metric: Option<u32>,
}

impl PushRoute {
    /// Create a new route
    pub fn new(network: &str, netmask: &str) -> Self {
        Self {
            network: network.to_string(),
            netmask: netmask.to_string(),
            gateway: None,
            metric: None,
        }
    }

    /// Encode as OpenVPN route directive
    pub fn encode(&self) -> String {
        let mut s = format!("route {} {}", self.network, self.netmask);
        if let Some(gw) = &self.gateway {
            s.push_str(&format!(" {}", gw));
        } else {
            s.push_str(" vpn_gateway");
        }
        if let Some(metric) = self.metric {
            s.push_str(&format!(" {}", metric));
        }
        s
    }

    /// Parse from OpenVPN route directive
    pub fn parse(s: &str) -> Result<Self> {
        let mut tokens = s.split_whitespace();
        tokens.next(); // skip "route"

        let network_str = tokens
            .next()
            .ok_or_else(|| ProtocolError::InvalidPacket("missing network in route".into()))?;

        // Validate network address
        validate_ipv4(network_str)?;
        let network = network_str.to_string();

        let netmask_str = tokens
            .next()
            .ok_or_else(|| ProtocolError::InvalidPacket("missing netmask in route".into()))?;

        // Validate netmask
        validate_ipv4(netmask_str)?;
        let netmask = netmask_str.to_string();

        let gateway = tokens.next().and_then(|g| {
            if g == "vpn_gateway" {
                None
            } else {
                // Validate gateway IP address
                validate_ipv4(g).ok().map(|_| g.to_string())
            }
        });

        let metric = tokens.next().and_then(|m| {
            m.parse::<u32>().ok().filter(|&m| m <= 9999) // Reasonable metric limit
        });

        Ok(Self {
            network,
            netmask,
            gateway,
            metric,
        })
    }
}

/// Network topology type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Topology {
    /// Point-to-point (net30)
    Net30,
    /// Point-to-point (p2p)
    P2P,
    /// Subnet mode (recommended)
    #[default]
    Subnet,
}

impl Topology {
    /// Parse from string
    pub fn parse(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "net30" => Topology::Net30,
            "p2p" => Topology::P2P,
            "subnet" => Topology::Subnet,
            _ => Topology::Subnet,
        }
    }

    /// Convert to string
    pub fn as_str(&self) -> &'static str {
        match self {
            Topology::Net30 => "net30",
            Topology::P2P => "p2p",
            Topology::Subnet => "subnet",
        }
    }
}

/// Authentication message from client
#[derive(Debug, Clone)]
pub struct AuthMessage {
    /// Username
    pub username: String,
    /// Password
    pub password: String,
}

impl AuthMessage {
    /// Maximum username length
    const MAX_USERNAME_LEN: usize = 256;
    /// Maximum password length
    const MAX_PASSWORD_LEN: usize = 1024;

    /// Parse from OpenVPN auth data
    pub fn parse(data: &[u8]) -> Result<Self> {
        // Format: username\0password\0
        // Security: Limit total input size to prevent DoS
        if data.len() > Self::MAX_USERNAME_LEN + Self::MAX_PASSWORD_LEN + 2 {
            return Err(ProtocolError::InvalidPacket("auth data too long".into()));
        }

        let s = std::str::from_utf8(data)
            .map_err(|_| ProtocolError::InvalidPacket("invalid UTF-8 in auth".into()))?;

        let parts: Vec<&str> = s.split('\0').collect();
        if parts.len() < 2 {
            return Err(ProtocolError::InvalidPacket("missing auth fields".into()));
        }

        let username = parts[0];
        let password = parts[1];

        // Validate lengths
        if username.len() > Self::MAX_USERNAME_LEN {
            return Err(ProtocolError::InvalidPacket(format!(
                "username too long (max {} bytes)",
                Self::MAX_USERNAME_LEN
            )));
        }
        if password.len() > Self::MAX_PASSWORD_LEN {
            return Err(ProtocolError::InvalidPacket(format!(
                "password too long (max {} bytes)",
                Self::MAX_PASSWORD_LEN
            )));
        }

        Ok(Self {
            username: username.to_string(),
            password: password.to_string(),
        })
    }

    /// Encode to OpenVPN auth format
    pub fn encode(&self) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(self.username.as_bytes());
        data.push(0);
        data.extend_from_slice(self.password.as_bytes());
        data.push(0);
        data
    }
}

/// Key method v2 data (exchanged during TLS handshake)
#[derive(Debug, Clone)]
pub struct KeyMethodV2 {
    /// Pre-master secret (48 bytes)
    pub pre_master: [u8; 48],
    /// Random data 1 (32 bytes) - used as EKM context and PRF seed
    pub random1: [u8; 32],
    /// Random data 2 (32 bytes) - used as additional PRF seed
    pub random2: [u8; 32],
    /// Options string
    pub options: String,
    /// Username (if using auth)
    pub username: Option<String>,
    /// Password (if using auth)
    pub password: Option<String>,
    /// Peer info
    pub peer_info: Option<String>,
}

impl KeyMethodV2 {
    /// Parse key method v2 data from bytes (received from TLS plaintext)
    ///
    /// Format (OpenVPN key_source + metadata):
    /// - 4 bytes: literal 0
    /// - 1 byte: key method (must be 2)
    /// - 48 bytes: pre-master secret
    /// - 32 bytes: random1
    /// - 32 bytes: random2
    /// - 2 bytes + N bytes: options string (length-prefixed, null-terminated)
    /// - 2 bytes + N bytes: username (length-prefixed, may be empty)
    /// - 2 bytes + N bytes: password (length-prefixed, may be empty)
    /// - 2 bytes + N bytes: peer_info (length-prefixed, may be empty)
    ///
    /// OpenVPN 2.x and 3 always write all three (empty when unused).
    pub fn parse(data: &[u8]) -> Result<Self> {
        Self::parse_prefix(data).map(|(km, _)| km)
    }

    /// Like [`Self::parse`], also returning how many bytes the key method
    /// used (anything after it is not part of it). Data ending before the
    /// last field is incomplete ([`ProtocolError::PacketTooShort`]): the
    /// rest is still to come.
    pub fn parse_prefix(data: &[u8]) -> Result<(Self, usize)> {
        // Minimum: 4 + 1 + 48 + 32 + 32 + 2 = 119 bytes
        if data.len() < 119 {
            return Err(ProtocolError::PacketTooShort {
                expected: 119,
                got: data.len(),
            });
        }

        let mut offset = 0;

        // Skip 4 bytes literal zero
        offset += 4;

        // Key method byte (must be 2)
        let key_method = data[offset];
        offset += 1;
        if key_method != 2 {
            return Err(ProtocolError::InvalidPacket(format!(
                "unsupported key method: {}",
                key_method
            )));
        }

        // Pre-master secret (48 bytes)
        let mut pre_master = [0u8; 48];
        pre_master.copy_from_slice(&data[offset..offset + 48]);
        offset += 48;

        // Random1 (32 bytes)
        let mut random1 = [0u8; 32];
        random1.copy_from_slice(&data[offset..offset + 32]);
        offset += 32;

        // Random2 (32 bytes)
        let mut random2 = [0u8; 32];
        random2.copy_from_slice(&data[offset..offset + 32]);
        offset += 32;

        // Options string (length-prefixed)
        let options = Self::read_length_prefixed_string(data, &mut offset)?;

        // Username, password and peer info (empty when unused)
        let mut field =
            || Self::read_field(data, &mut offset).map(|s| (!s.is_empty()).then_some(s));
        let username = field()?;
        let password = field()?;
        let peer_info = field()?;

        Ok((
            Self {
                pre_master,
                random1,
                random2,
                options,
                username,
                password,
                peer_info,
            },
            offset,
        ))
    }

    /// A length-prefixed field at `offset` (advancing `offset` past it),
    /// decoded leniently: invalid UTF-8 is replaced and trailing NULs are
    /// dropped. Cut off by the end of the data, it is incomplete
    /// ([`ProtocolError::PacketTooShort`]).
    fn read_field(data: &[u8], offset: &mut usize) -> Result<String> {
        let incomplete = ProtocolError::PacketTooShort {
            expected: *offset + 2,
            got: data.len(),
        };
        let Some(len_bytes) = data.get(*offset..*offset + 2) else {
            return Err(incomplete);
        };
        let len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
        let Some(bytes) = data.get(*offset + 2..*offset + 2 + len) else {
            return Err(incomplete);
        };
        *offset += 2 + len;
        Ok(String::from_utf8_lossy(bytes)
            .trim_end_matches('\0')
            .to_string())
    }

    /// Parse key method v2 data from server (received from TLS plaintext)
    ///
    /// The server format omits the pre_master secret, only sending:
    /// - 4 bytes: literal 0
    /// - 1 byte: key method (must be 2)
    /// - 32 bytes: random1
    /// - 32 bytes: random2
    /// - 2 bytes + N bytes: options string (length-prefixed, null-terminated)
    pub fn parse_from_server(data: &[u8]) -> Result<Self> {
        // Minimum: 4 + 1 + 32 + 32 + 2 = 71 bytes
        if data.len() < 71 {
            return Err(ProtocolError::PacketTooShort {
                expected: 71,
                got: data.len(),
            });
        }

        let mut offset = 0;

        // Skip 4 bytes literal zero
        offset += 4;

        // Key method byte (must be 2)
        let key_method = data[offset];
        offset += 1;
        if key_method != 2 {
            return Err(ProtocolError::InvalidPacket(format!(
                "unsupported key method: {}",
                key_method
            )));
        }

        // Server does NOT send pre_master - only random1 and random2

        // Random1 (32 bytes)
        let mut random1 = [0u8; 32];
        random1.copy_from_slice(&data[offset..offset + 32]);
        offset += 32;

        // Random2 (32 bytes)
        let mut random2 = [0u8; 32];
        random2.copy_from_slice(&data[offset..offset + 32]);
        offset += 32;

        // Options string (length-prefixed)
        let options = Self::read_length_prefixed_string(data, &mut offset)?;

        Ok(Self {
            pre_master: [0u8; 48], // Not sent by server
            random1,
            random2,
            options,
            username: None,
            password: None,
            peer_info: None,
        })
    }

    /// Read a length-prefixed string from the buffer
    fn read_length_prefixed_string(data: &[u8], offset: &mut usize) -> Result<String> {
        if *offset + 2 > data.len() {
            return Err(ProtocolError::PacketTooShort {
                expected: *offset + 2,
                got: data.len(),
            });
        }
        let len = u16::from_be_bytes([data[*offset], data[*offset + 1]]) as usize;
        *offset += 2;
        if *offset + len > data.len() {
            return Err(ProtocolError::PacketTooShort {
                expected: *offset + len,
                got: data.len(),
            });
        }
        let s = std::str::from_utf8(&data[*offset..*offset + len])
            .map_err(|_| ProtocolError::InvalidPacket("invalid UTF-8 in key method v2".into()))?;
        *offset += len;
        // Trim trailing null bytes (OpenVPN often null-terminates strings)
        Ok(s.trim_end_matches('\0').to_string())
    }

    /// Write a null-terminated string in OpenVPN's wire format:
    /// u16 length (including null terminator) + string bytes + null byte
    fn write_string(buf: &mut Vec<u8>, s: &str) {
        let len = s.len() + 1; // include null terminator
        buf.extend_from_slice(&(len as u16).to_be_bytes());
        buf.extend_from_slice(s.as_bytes());
        buf.push(0); // null terminator
    }

    /// Encode to bytes (OpenVPN key_method_v2 wire format)
    ///
    /// When `is_server` is true (server writing its response), pre_master is
    /// NOT included in the key source material -- only random1 and random2.
    /// When `is_server` is false (client writing), pre_master IS included.
    /// This matches the OpenVPN key_source2_randomize_write asymmetry.
    pub fn encode(&self, is_server: bool) -> Vec<u8> {
        let mut buf = Vec::new();

        // Literal 0
        buf.extend_from_slice(&[0u8; 4]);

        // Key method (2)
        buf.push(2);

        // Key source material:
        // Client writes: pre_master(48) + random1(32) + random2(32) = 112 bytes
        // Server writes: random1(32) + random2(32) = 64 bytes
        if !is_server {
            buf.extend_from_slice(&self.pre_master);
        }

        // Random1 (32 bytes)
        buf.extend_from_slice(&self.random1);

        // Random2 (32 bytes)
        buf.extend_from_slice(&self.random2);

        // Options string (null-terminated, length includes null)
        Self::write_string(&mut buf, &self.options);

        // Username (optional, null-terminated)
        if let Some(username) = &self.username {
            Self::write_string(&mut buf, username);
        } else {
            Self::write_string(&mut buf, "");
        }

        // Password (optional, null-terminated)
        if let Some(password) = &self.password {
            Self::write_string(&mut buf, password);
        } else {
            Self::write_string(&mut buf, "");
        }

        // Peer info (written empty when unset, as OpenVPN does: a client's
        // key method is only complete with it)
        if let Some(peer_info) = &self.peer_info {
            Self::write_string(&mut buf, peer_info);
        } else if !is_server {
            Self::write_string(&mut buf, "");
        }

        buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key_method(username: Option<&str>, peer_info: Option<&str>) -> KeyMethodV2 {
        KeyMethodV2 {
            pre_master: [1; 48],
            random1: [2; 32],
            random2: [3; 32],
            options: "V4,dev-type tun".to_string(),
            username: username.map(str::to_string),
            password: username.map(|_| "hunter2".to_string()),
            peer_info: peer_info.map(str::to_string),
        }
    }

    #[test]
    fn key_method_reports_its_length() {
        for peer_info in [Some("IV_VER=2.6.12\nIV_CIPHERS=AES-256-GCM"), None] {
            let encoded = test_key_method(None, peer_info).encode(false);
            let mut data = encoded.clone();
            data.extend_from_slice(b"PUSH_REQUEST\0");
            let (parsed, used) = KeyMethodV2::parse_prefix(&data).unwrap();
            assert_eq!(used, encoded.len());
            assert_eq!(&data[used..], b"PUSH_REQUEST\0");
            assert_eq!(parsed.peer_info.as_deref(), peer_info);
            assert_eq!(parsed.options, "V4,dev-type tun");
        }
    }

    #[test]
    fn cut_off_key_method_is_incomplete() {
        let km = test_key_method(Some("alice"), Some("IV_CIPHERS=CHACHA20-POLY1305"));
        let encoded = km.encode(false);
        // Wherever a TLS record boundary falls, even between fields, the
        // rest is awaited instead of parsed without it
        for cut in 0..encoded.len() {
            assert!(
                matches!(
                    KeyMethodV2::parse_prefix(&encoded[..cut]),
                    Err(ProtocolError::PacketTooShort { .. })
                ),
                "cut at {cut}"
            );
        }
        let (parsed, used) = KeyMethodV2::parse_prefix(&encoded).unwrap();
        assert_eq!(used, encoded.len());
        assert_eq!(parsed.peer_info, km.peer_info);
    }

    #[test]
    fn non_utf8_fields_do_not_end_the_key_method() {
        let km = test_key_method(Some("jxrg"), Some("IV_CIPHERS=CHACHA20-POLY1305"));
        let mut encoded = km.encode(false);
        // A Latin-1 username: "j\xf6rg"
        let at = encoded.windows(4).position(|w| w == b"jxrg").unwrap();
        encoded[at + 1] = 0xf6;
        let (parsed, used) = KeyMethodV2::parse_prefix(&encoded).unwrap();
        assert_eq!(used, encoded.len());
        assert_eq!(parsed.username.as_deref(), Some("j\u{fffd}rg"));
        assert_eq!(parsed.password.as_deref(), Some("hunter2"));
        assert_eq!(parsed.peer_info, km.peer_info);
    }

    #[test]
    fn test_push_reply_roundtrip() {
        let mut reply = PushReply {
            ifconfig: Some(("10.8.0.2".to_string(), "255.255.255.0".to_string())),
            redirect_gateway: true,
            ..Default::default()
        };
        reply.dns.push("1.1.1.1".to_string());
        reply
            .routes
            .push(PushRoute::new("192.168.1.0", "255.255.255.0"));

        let encoded = reply.encode();
        let parsed = PushReply::parse(&encoded).unwrap();

        assert_eq!(parsed.ifconfig, reply.ifconfig);
        assert_eq!(parsed.dns, reply.dns);
        assert!(parsed.redirect_gateway);
    }

    #[test]
    fn test_auth_message() {
        let auth = AuthMessage {
            username: "user".to_string(),
            password: "pass".to_string(),
        };

        let encoded = auth.encode();
        let parsed = AuthMessage::parse(&encoded).unwrap();

        assert_eq!(parsed.username, "user");
        assert_eq!(parsed.password, "pass");
    }
}

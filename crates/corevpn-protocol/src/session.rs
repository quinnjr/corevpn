//! Protocol Session Management

use std::time::{Duration, Instant};

use bytes::Bytes;

use corevpn_crypto::{CipherSuite, KeyMaterial};

use crate::packet::ControlPacketData;
use crate::{
    DataChannel, DataPacket, KeyId, OpCode, Packet, ProtocolError, ReliableConfig,
    ReliableTransport, Result, TlsRecordReassembler,
};

/// Protocol session state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolState {
    /// Initial state, waiting for client hello
    Initial,
    /// TLS handshake in progress
    TlsHandshake,
    /// Key exchange in progress
    KeyExchange,
    /// Authentication in progress
    Authenticating,
    /// Session fully established
    Established,
    /// Rekeying in progress
    Rekeying,
    /// Session terminated
    Terminated,
}

/// Session ID type (8 bytes)
pub type SessionIdBytes = [u8; 8];

/// Replay window for tls-auth packet IDs
/// Uses a 64-bit bitmap to track the last 64 packet IDs
struct ReplayWindow {
    /// Highest seen packet ID
    highest: u32,
    /// Bitmap of recently seen packets (relative to highest)
    /// Bit 0 = highest, bit N = highest - N
    bitmap: u64,
}

impl ReplayWindow {
    /// Window size in packets (64 bits = 64 packet tracking)
    const WINDOW_SIZE: u32 = 64;

    fn new() -> Self {
        Self {
            highest: 0,
            bitmap: 0,
        }
    }

    /// Check if packet ID is valid (not replayed) and update window
    ///
    /// Returns true if the packet should be processed, false if it's a replay
    /// or too old.
    fn check_and_update(&mut self, packet_id: u32) -> bool {
        // Packet ID 0 is invalid (counter starts at 1)
        if packet_id == 0 {
            return false;
        }

        if packet_id > self.highest {
            // New highest packet - advance window
            let shift = packet_id - self.highest;

            if shift >= Self::WINDOW_SIZE {
                // Packet is way ahead, clear entire window
                self.bitmap = 1; // Only mark current packet
            } else {
                // Shift window and mark current packet
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest = packet_id;
            true
        } else {
            // Packet is at or before highest
            let diff = self.highest - packet_id;

            // Check if packet is within window
            if diff >= Self::WINDOW_SIZE {
                return false; // Too old
            }

            // Check if already seen using bit test
            let mask = 1u64 << diff;
            if self.bitmap & mask != 0 {
                return false; // Replay detected
            }

            // Mark as seen
            self.bitmap |= mask;
            true
        }
    }

    /// Reset the replay window (e.g., for key renegotiation)
    fn reset(&mut self) {
        self.highest = 0;
        self.bitmap = 0;
    }
}

/// Protocol session
pub struct ProtocolSession {
    /// Local session ID
    local_session_id: SessionIdBytes,
    /// Remote session ID
    remote_session_id: Option<SessionIdBytes>,
    /// Current protocol state
    state: ProtocolState,
    /// Current key ID
    current_key_id: KeyId,
    /// Reliable transport for control channel
    reliable: ReliableTransport,
    /// TLS record reassembler
    tls_reassembler: TlsRecordReassembler,
    /// Data channels (one per key ID)
    data_channels: [Option<DataChannel>; 8],
    /// Peer ID (for P_DATA_V2)
    peer_id: Option<u32>,
    /// Use tls-auth
    use_tls_auth: bool,
    /// tls-auth key
    tls_auth_key: Option<corevpn_crypto::HmacAuth>,
    /// Replay window for tls-auth packet IDs
    replay_window: ReplayWindow,
    /// tls-auth timestamp of the client's hard reset (OpenVPN fixes it when
    /// the session starts), to tell a restarted client from a replay
    remote_start_time: Option<u32>,
    /// Outgoing tls-auth packet ID counter (for replay protection)
    tls_auth_packet_id: u32,
    /// Session creation time
    created_at: Instant,
    /// Last activity time
    last_activity: Instant,
    /// Cipher suite to use
    cipher_suite: CipherSuite,
    /// TLS data chunks waiting for room in the reliable send window
    send_queue: std::collections::VecDeque<Bytes>,
    /// Opcode of reliable packets that are not P_CONTROL_V1 (hard resets),
    /// so a retransmit resends the same packet type
    reliable_opcodes: std::collections::HashMap<u32, OpCode>,
    /// Whether the peer has acknowledged one of our packets with our
    /// session ID, i.e. shown that it receives what we send. Until then no
    /// TLS data is sent and nothing is retransmitted on a timer, so a
    /// spoofed source address cannot be flooded (reflection).
    peer_confirmed: bool,
}

impl ProtocolSession {
    /// Create a new server-side session
    pub fn new_server(cipher_suite: CipherSuite) -> Self {
        Self::with_reliable_config(cipher_suite, ReliableConfig::default())
    }

    /// A server-side session with custom reliable-transport timing
    pub(crate) fn with_reliable_config(cipher_suite: CipherSuite, config: ReliableConfig) -> Self {
        Self {
            local_session_id: corevpn_crypto::generate_session_id(),
            remote_session_id: None,
            state: ProtocolState::Initial,
            current_key_id: KeyId::default(),
            reliable: ReliableTransport::new(config),
            tls_reassembler: TlsRecordReassembler::new(65536),
            data_channels: Default::default(),
            peer_id: None,
            use_tls_auth: false,
            tls_auth_key: None,
            replay_window: ReplayWindow::new(),
            remote_start_time: None,
            tls_auth_packet_id: 1, // OpenVPN packet IDs start at 1 (0 is invalid)
            created_at: Instant::now(),
            last_activity: Instant::now(),
            cipher_suite,
            send_queue: std::collections::VecDeque::new(),
            reliable_opcodes: std::collections::HashMap::new(),
            peer_confirmed: false,
        }
    }

    /// Create a new client-side session
    pub fn new_client(cipher_suite: CipherSuite) -> Self {
        let mut session = Self::new_server(cipher_suite);
        session.state = ProtocolState::Initial;
        // The client chose the server; it may retransmit freely
        session.peer_confirmed = true;
        session
    }

    /// Get local session ID
    pub fn local_session_id(&self) -> &SessionIdBytes {
        &self.local_session_id
    }

    /// Get remote session ID
    pub fn remote_session_id(&self) -> Option<&SessionIdBytes> {
        self.remote_session_id.as_ref()
    }

    /// Get current state
    pub fn state(&self) -> ProtocolState {
        self.state
    }

    /// Set state
    pub fn set_state(&mut self, state: ProtocolState) {
        self.state = state;
        self.last_activity = Instant::now();
    }

    /// Set remote session ID
    pub fn set_remote_session_id(&mut self, id: SessionIdBytes) {
        self.remote_session_id = Some(id);
    }

    /// Enable tls-auth
    pub fn set_tls_auth(&mut self, key: corevpn_crypto::HmacAuth) {
        self.use_tls_auth = true;
        self.tls_auth_key = Some(key);
    }

    /// Update the cipher suite (e.g., after NCP cipher negotiation)
    pub fn set_cipher_suite(&mut self, cipher_suite: CipherSuite) {
        self.cipher_suite = cipher_suite;
    }

    /// Process incoming packet
    pub fn process_packet(&mut self, data: &[u8]) -> Result<ProcessedPacket> {
        self.last_activity = Instant::now();

        // Verify HMAC if tls-auth enabled for control packets
        if self.use_tls_auth {
            if let Some(key) = &self.tls_auth_key {
                if !data.is_empty() && OpCode::from_byte(data[0])?.is_control() {
                    // OpenVPN tls-auth wire format:
                    // [opcode(1)] [session_id(8)] [HMAC(32)] [pid(4)] [time(4)] [rest...]
                    //
                    // HMAC covers (via swap_hmac rearrangement):
                    // [pid(4)] [time(4)] [opcode(1)] [session_id(8)] [rest...]
                    // = data[41..49] ++ data[0..9] ++ data[49..]
                    if data.len() < 49 {
                        return Err(ProtocolError::PacketTooShort {
                            expected: 49,
                            got: data.len(),
                        });
                    }

                    let mut hmac = [0u8; 32];
                    hmac.copy_from_slice(&data[9..41]); // HMAC at offset 9

                    // Build HMAC input: pid + time + opcode + session_id + rest
                    let mut hmac_input = Vec::with_capacity(8 + 9 + data.len() - 49);
                    hmac_input.extend_from_slice(&data[41..49]); // pid(4) + time(4)
                    hmac_input.extend_from_slice(&data[0..9]); // opcode(1) + session_id(8)
                    hmac_input.extend_from_slice(&data[49..]); // rest

                    key.verify(&hmac_input, &hmac)?;
                }
            }
        }

        let packet = Packet::parse(data, self.use_tls_auth)?;

        match packet {
            Packet::Control(ctrl) => self.process_control_packet(ctrl),
            Packet::Data(data_pkt) => self.process_data_packet(data_pkt),
        }
    }

    fn process_control_packet(&mut self, ctrl: ControlPacketData) -> Result<ProcessedPacket> {
        // A hard reset with a new session ID for a session that already
        // started is checked before this session's replay window: it belongs
        // to a new session, whose tls-auth packet IDs start again from 1.
        if matches!(
            ctrl.header.opcode,
            OpCode::HardResetClientV2 | OpCode::HardResetClientV3
        ) && self.state != ProtocolState::Initial
            && ctrl.header.session_id != self.remote_session_id
        {
            // Only an authenticated (tls-auth, HMAC checked in
            // process_packet) hard reset started no earlier than this
            // session may replace it: otherwise one spoofed or replayed
            // packet could tear down a live session.
            let restarted = self.use_tls_auth
                && matches!(
                    (ctrl.header.timestamp, self.remote_start_time),
                    (Some(new), Some(current)) if new >= current
                );
            return Ok(if restarted {
                ProcessedPacket::NewSessionHardReset
            } else {
                ProcessedPacket::None
            });
        }

        // Check replay protection for tls-auth packets
        if self.use_tls_auth {
            if let Some(packet_id) = ctrl.header.packet_id {
                if !self.replay_window.check_and_update(packet_id) {
                    return Err(ProtocolError::ReplayDetected);
                }
            }
        }

        // Process ACKs. They must echo our session ID: otherwise anyone
        // could cancel our retransmits by forging ACKs. An ACK of one of our
        // pending packets with our session ID also proves the peer receives
        // what we send (an off-path spoofer cannot know the session ID).
        if !ctrl.acks.is_empty() && ctrl.remote_session_id == Some(self.local_session_id) {
            if ctrl.acks.iter().any(|id| self.reliable.is_pending(*id)) {
                self.peer_confirmed = true;
            }
            self.reliable.process_acks(&ctrl.acks);
            for id in &ctrl.acks {
                self.reliable_opcodes.remove(id);
            }
        }

        // Handle different opcodes
        match ctrl.header.opcode {
            OpCode::HardResetClientV2 | OpCode::HardResetClientV3
                if self.state != ProtocolState::Initial =>
            {
                // The client retrying the hard reset of this session (its
                // first one, or our response, was lost). Re-ACK it: our response may have carried the only ACK
                if let Some(packet_id) = ctrl.message_packet_id {
                    let _ = self.reliable.receive(packet_id, Bytes::new())?;
                }
                Ok(ProcessedPacket::RepeatedHardReset)
            }
            OpCode::HardResetClientV2 | OpCode::HardResetClientV3 => {
                // Client initiating connection
                // Security: Validate session ID - generate new one instead of accepting client's
                // This prevents session fixation attacks
                if let Some(remote_sid) = ctrl.header.session_id {
                    // Validate session ID is not all zeros or obviously malicious
                    if remote_sid == [0; 8] {
                        return Err(ProtocolError::InvalidSessionId);
                    }
                    // Accept the session ID but we'll use our own for the response
                    self.remote_session_id = Some(remote_sid);
                }
                self.remote_start_time = ctrl.header.timestamp;

                // Queue ACK for the client's hard reset packet via the reliable
                // transport so it will be included in our response
                if let Some(packet_id) = ctrl.message_packet_id {
                    let _ = self.reliable.receive(packet_id, Bytes::new())?;
                }

                self.state = ProtocolState::TlsHandshake;

                Ok(ProcessedPacket::HardReset {
                    session_id: self.local_session_id,
                })
            }
            OpCode::HardResetServerV2 => {
                // Server response to hard reset
                if let Some(remote_sid) = ctrl.header.session_id {
                    self.remote_session_id = Some(remote_sid);
                }

                // ACK the server's hard reset via reliable transport
                if let Some(packet_id) = ctrl.message_packet_id {
                    let _ = self.reliable.receive(packet_id, Bytes::new())?;
                }

                self.state = ProtocolState::TlsHandshake;

                Ok(ProcessedPacket::HardResetAck)
            }
            OpCode::ControlV1 => {
                // TLS data
                if let Some(packet_id) = ctrl.message_packet_id {
                    for data in self.reliable.receive(packet_id, ctrl.payload.clone())? {
                        self.tls_reassembler.add(&data)?;
                    }
                    let records = self.tls_reassembler.extract_records();
                    if !records.is_empty() {
                        return Ok(ProcessedPacket::TlsData(records));
                    }
                }
                Ok(ProcessedPacket::None)
            }
            OpCode::AckV1 => {
                // Pure ACK, already processed above
                Ok(ProcessedPacket::None)
            }
            OpCode::SoftResetV1 => {
                // Key renegotiation
                self.state = ProtocolState::Rekeying;
                Ok(ProcessedPacket::SoftReset)
            }
            _ => Err(ProtocolError::UnknownOpcode(ctrl.header.opcode as u8)),
        }
    }

    fn process_data_packet(
        &mut self,
        data_pkt: crate::packet::DataPacketData,
    ) -> Result<ProcessedPacket> {
        let packet = DataPacket {
            key_id: data_pkt.header.key_id,
            peer_id: data_pkt.peer_id,
            payload: data_pkt.payload,
        };

        let key_id = packet.key_id.0 as usize;
        if let Some(channel) = &mut self.data_channels[key_id] {
            let decrypted = channel.decrypt(&packet)?;
            Ok(ProcessedPacket::Data(decrypted))
        } else {
            Err(ProtocolError::KeyNotAvailable(packet.key_id.0))
        }
    }

    /// Create a hard reset client packet (client initiating connection)
    pub fn create_hard_reset_client(&mut self) -> Result<Bytes> {
        let (packet_id, _) = self.reliable.send(Bytes::new())?;
        self.reliable_opcodes
            .insert(packet_id, OpCode::HardResetClientV2);

        let packet = crate::packet::ControlPacketData {
            header: crate::PacketHeader {
                opcode: OpCode::HardResetClientV2,
                key_id: KeyId::default(),
                session_id: Some(self.local_session_id),
                hmac: None,
                packet_id: None,
                timestamp: None,
            },
            remote_session_id: None, // No remote session yet
            acks: vec![],
            message_packet_id: Some(packet_id),
            payload: Bytes::new(),
        };

        let serialized = Packet::Control(packet).serialize();
        Ok(self.maybe_wrap_tls_auth(serialized.freeze()))
    }

    /// Create a hard reset response packet
    pub fn create_hard_reset_response(&mut self) -> Result<Bytes> {
        // Register with reliable transport to get a message_packet_id.
        // OpenVPN requires all control packets (including hard resets) to
        // carry a message_packet_id for the reliable transport layer.
        let (packet_id, _) = self.reliable.send(Bytes::new())?;
        self.reliable_opcodes
            .insert(packet_id, OpCode::HardResetServerV2);

        let packet = crate::packet::ControlPacketData {
            header: crate::PacketHeader {
                opcode: OpCode::HardResetServerV2,
                key_id: KeyId::default(),
                session_id: Some(self.local_session_id),
                hmac: None,
                packet_id: None,
                timestamp: None,
            },
            remote_session_id: self.remote_session_id,
            acks: self.reliable.get_acks(),
            message_packet_id: Some(packet_id),
            payload: Bytes::new(),
        };

        let serialized = Packet::Control(packet).serialize();
        Ok(self.maybe_wrap_tls_auth(serialized.freeze()))
    }

    /// Maximum payload size for a single control channel packet.
    /// OpenVPN splits TLS data across multiple control packets to stay within
    /// the link MTU. We use 1100 bytes to leave room for:
    /// - 1 byte opcode + 8 bytes session_id + 1 byte ack_count
    /// - up to ~12 bytes ACKs + remote_session_id
    /// - 4 bytes message_packet_id
    /// - 20 bytes HMAC (if tls-auth)
    /// - 8 bytes packet_id + timestamp (if tls-auth)
    /// - 20 bytes IP header + 8 bytes UDP header
    ///
    /// Total overhead ~82 bytes, so 1100 + 82 = 1182 < 1500 MTU
    const MAX_CONTROL_PAYLOAD: usize = 1100;

    /// Most TLS data chunks that may wait for send-window room (about
    /// 140 KB; a post-quantum handshake flight needs about 10)
    const MAX_SEND_QUEUE: usize = 128;

    /// Create control packets with TLS data, splitting across multiple
    /// packets if the data exceeds the maximum control channel payload size.
    /// This prevents oversized UDP datagrams that would require IP fragmentation.
    ///
    /// Only as many packets as fit in the reliable send window are returned;
    /// the rest wait in order and are released by
    /// [`Self::take_queued_control_packets`] as the peer acknowledges. A
    /// post-quantum (ML-DSA) handshake flight is larger than one window.
    pub fn create_control_packets(&mut self, tls_data: Bytes) -> Result<Vec<Bytes>> {
        let chunks = tls_data.len().div_ceil(Self::MAX_CONTROL_PAYLOAD).max(1);
        if self.send_queue.len() + chunks > Self::MAX_SEND_QUEUE {
            return Err(ProtocolError::InvalidPacket(
                "control send queue full".into(),
            ));
        }
        let mut offset = 0;
        loop {
            let end = std::cmp::min(offset + Self::MAX_CONTROL_PAYLOAD, tls_data.len());
            self.send_queue.push_back(tls_data.slice(offset..end));
            offset = end;
            if offset >= tls_data.len() {
                break;
            }
        }
        self.take_queued_control_packets()
    }

    /// Control packets for queued TLS data that now fit in the send window
    /// (call after processing incoming packets, which may carry ACKs)
    pub fn take_queued_control_packets(&mut self) -> Result<Vec<Bytes>> {
        let mut packets = Vec::new();
        while self.peer_confirmed && self.reliable.has_send_room() {
            let Some(chunk) = self.send_queue.pop_front() else {
                break;
            };
            packets.push(self.create_single_control_packet(chunk)?);
        }
        Ok(packets)
    }

    /// Whether TLS data is still waiting for send-window room
    pub fn has_queued_control_data(&self) -> bool {
        !self.send_queue.is_empty()
    }

    /// Create a single control packet with TLS data (internal helper)
    fn create_single_control_packet(&mut self, tls_data: Bytes) -> Result<Bytes> {
        let (packet_id, _) = self.reliable.send(tls_data.clone())?;

        let packet = crate::packet::ControlPacketData {
            header: crate::PacketHeader {
                opcode: OpCode::ControlV1,
                key_id: self.current_key_id,
                session_id: Some(self.local_session_id),
                hmac: None,
                packet_id: None,
                timestamp: None,
            },
            remote_session_id: self.remote_session_id,
            acks: self.reliable.get_acks(),
            message_packet_id: Some(packet_id),
            payload: tls_data,
        };

        let serialized = Packet::Control(packet).serialize();
        Ok(self.maybe_wrap_tls_auth(serialized.freeze()))
    }

    /// Create an ACK packet
    pub fn create_ack_packet(&mut self) -> Option<Bytes> {
        let acks = self.reliable.get_acks();
        if acks.is_empty() {
            return None;
        }

        let packet = crate::packet::ControlPacketData {
            header: crate::PacketHeader {
                opcode: OpCode::AckV1,
                key_id: self.current_key_id,
                session_id: Some(self.local_session_id),
                hmac: None,
                packet_id: None,
                timestamp: None,
            },
            remote_session_id: self.remote_session_id,
            acks,
            message_packet_id: None,
            payload: Bytes::new(),
        };

        let serialized = Packet::Control(packet).serialize();
        Some(self.maybe_wrap_tls_auth(serialized.freeze()))
    }

    /// Install data channel keys
    pub fn install_keys(&mut self, key_material: &KeyMaterial, is_server: bool) {
        let key_id = self.current_key_id;
        let idx = key_id.0 as usize;

        let (encrypt_key, decrypt_key) = if is_server {
            (
                key_material.server_data_key(self.cipher_suite),
                key_material.client_data_key(self.cipher_suite),
            )
        } else {
            (
                key_material.client_data_key(self.cipher_suite),
                key_material.server_data_key(self.cipher_suite),
            )
        };

        // Use V2 data packets only if we have a negotiated peer_id.
        // When peer_id is None, both sides use P_DATA_V1 where the
        // opcode is NOT included in the AEAD AAD.
        let use_v2 = self.peer_id.is_some();
        self.data_channels[idx] = Some(DataChannel::new(
            key_id,
            encrypt_key,
            decrypt_key,
            use_v2,
            self.peer_id,
        ));
    }

    /// Encrypt data for transmission
    pub fn encrypt_data(&mut self, data: &[u8]) -> Result<Bytes> {
        let idx = self.current_key_id.0 as usize;
        if let Some(channel) = &mut self.data_channels[idx] {
            let packet = channel.encrypt(data)?;
            Ok(packet.serialize().freeze())
        } else {
            Err(ProtocolError::KeyNotAvailable(self.current_key_id.0))
        }
    }

    /// Get packets needing retransmission.
    ///
    /// Empty until the peer has confirmed it receives our packets
    /// ([`Self::peer_confirmed`]): otherwise one spoofed hard reset would
    /// make the server send to the forged address again and again
    /// (reflection). An unconfirmed peer instead gets
    /// [`Self::resend_hard_reset_response`], one packet per packet it sends.
    pub fn get_retransmits(&mut self) -> Vec<Bytes> {
        if !self.peer_confirmed {
            return Vec::new();
        }
        self.reliable
            .get_retransmits()
            .into_iter()
            .map(|(id, data)| self.rebuild_reliable_packet(id, data))
            .collect()
    }

    /// The hard reset response again, if it is still unacknowledged, with
    /// a fresh tls-auth packet ID (resending the original bytes would be
    /// dropped by the peer as a replay)
    pub fn resend_hard_reset_response(&mut self) -> Option<Bytes> {
        let id = self
            .reliable_opcodes
            .iter()
            .find(|(_, opcode)| **opcode == OpCode::HardResetServerV2)
            .map(|(id, _)| *id)?;
        let data = self.reliable.pending_data(id)?;
        Some(self.rebuild_reliable_packet(id, data))
    }

    /// Serialize a reliable packet again with its original ID and type
    fn rebuild_reliable_packet(&mut self, id: u32, data: Bytes) -> Bytes {
        let opcode = self
            .reliable_opcodes
            .get(&id)
            .copied()
            .unwrap_or(OpCode::ControlV1);
        let key_id = if opcode == OpCode::ControlV1 {
            self.current_key_id
        } else {
            KeyId::default()
        };
        let packet = crate::packet::ControlPacketData {
            header: crate::PacketHeader {
                opcode,
                key_id,
                session_id: Some(self.local_session_id),
                hmac: None,
                packet_id: None,
                timestamp: None,
            },
            remote_session_id: self.remote_session_id,
            // Carry pending ACKs: for a hard reset response this is the
            // client's hard reset, which the lost original acknowledged
            acks: self.reliable.get_acks(),
            message_packet_id: Some(id),
            payload: data,
        };
        let serialized = Packet::Control(packet).serialize();
        self.maybe_wrap_tls_auth(serialized.freeze())
    }

    /// Whether the peer has acknowledged one of our packets with our
    /// session ID (see [`Self::get_retransmits`])
    pub fn peer_confirmed(&self) -> bool {
        self.peer_confirmed
    }

    /// Whether sent control packets await ACKs or TLS data awaits window room
    pub fn has_unacked_control_data(&self) -> bool {
        self.reliable.has_pending() || !self.send_queue.is_empty()
    }

    /// Whether a control packet went unacknowledged through every
    /// retransmit: the peer is gone and the session should be dropped
    pub fn has_failed(&self) -> bool {
        self.reliable.has_failed()
    }

    /// Check if we should send an ACK
    pub fn should_send_ack(&self) -> bool {
        self.reliable.should_send_ack()
    }

    /// Get next timeout
    pub fn next_timeout(&self) -> Option<Duration> {
        self.reliable.next_timeout()
    }

    /// Check if session is established
    pub fn is_established(&self) -> bool {
        self.state == ProtocolState::Established
    }

    /// Get session duration
    pub fn duration(&self) -> Duration {
        self.created_at.elapsed()
    }

    /// Get idle time
    pub fn idle_time(&self) -> Duration {
        self.last_activity.elapsed()
    }

    fn maybe_wrap_tls_auth(&mut self, data: Bytes) -> Bytes {
        if self.use_tls_auth {
            if let Some(key) = &self.tls_auth_key {
                // OpenVPN tls-auth wire format:
                // [opcode(1)] [session_id(8)] [HMAC(32)] [pid(4)] [time(4)] [rest...]
                //
                // Input `data` is a serialized packet: [opcode(1)] [session_id(8)] [rest...]
                //
                // HMAC is computed over (internal/swap format):
                //   [pid(4)] [time(4)] [opcode(1)] [session_id(8)] [rest...]
                // Which equals: pid_bytes + time_bytes + entire_input_data
                //
                // Wire output: data[0..9] + HMAC + pid_bytes + time_bytes + data[9..]

                if data.len() < 9 {
                    return data;
                }

                // Allocate outgoing packet ID
                let packet_id = self.tls_auth_packet_id;
                self.tls_auth_packet_id += 1;

                // Current timestamp
                let timestamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as u32;

                let pid_bytes = packet_id.to_be_bytes();
                let time_bytes = timestamp.to_be_bytes();

                // Build HMAC input: pid + time + entire original packet
                // (This matches OpenVPN's swap_hmac internal format)
                let mut hmac_input = Vec::with_capacity(8 + data.len());
                hmac_input.extend_from_slice(&pid_bytes);
                hmac_input.extend_from_slice(&time_bytes);
                hmac_input.extend_from_slice(&data); // opcode + session_id + rest

                let hmac = key.authenticate(&hmac_input);

                // Build wire format: [opcode+session_id] [HMAC] [pid] [time] [rest]
                let mut output = Vec::with_capacity(data.len() + 32 + 8);
                output.extend_from_slice(&data[0..9]); // opcode(1) + session_id(8)
                output.extend_from_slice(&hmac); // HMAC(32)
                output.extend_from_slice(&pid_bytes); // pid(4)
                output.extend_from_slice(&time_bytes); // time(4)
                output.extend_from_slice(&data[9..]); // rest (ack_stuff, msg_pid, payload)

                return Bytes::from(output);
            }
        }
        data
    }

    /// Rotate to next key ID (for rekeying)
    pub fn rotate_key(&mut self) {
        self.current_key_id = self.current_key_id.next();
        // Reset replay window on key rotation
        self.replay_window.reset();
    }
}

/// Result of processing a packet
#[derive(Debug)]
pub enum ProcessedPacket {
    /// No action needed
    None,
    /// Hard reset from client
    HardReset {
        /// Session ID for the new connection
        session_id: SessionIdBytes,
    },
    /// Hard reset acknowledged
    HardResetAck,
    /// The client repeated the hard reset of this session (its ACK is
    /// queued; answer with the hard reset response or an ACK)
    RepeatedHardReset,
    /// An authenticated (tls-auth) hard reset with a different session ID,
    /// started no earlier than this session: the client restarted, and a new
    /// session should replace this one. Unauthenticated ones are ignored.
    NewSessionHardReset,
    /// TLS records to process
    TlsData(Vec<Bytes>),
    /// Decrypted data packet
    Data(Bytes),
    /// Soft reset (rekey)
    SoftReset,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_does_not_timer_retransmit_to_an_unconfirmed_peer() {
        let config = ReliableConfig {
            initial_rto: Duration::ZERO,
            max_rto: Duration::ZERO,
            ..ReliableConfig::default()
        };
        let mut client = ProtocolSession::new_client(CipherSuite::default());
        let mut server = ProtocolSession::with_reliable_config(CipherSuite::default(), config);
        server
            .process_packet(&client.create_hard_reset_client().unwrap())
            .unwrap();
        let response = server.create_hard_reset_response().unwrap();
        assert!(server.get_retransmits().is_empty(), "reflection");

        // A spoofed follow-up that cannot echo our session ID confirms
        // nothing: the server's TLS output stays queued
        let mut spoofer = ProtocolSession::new_client(CipherSuite::default());
        spoofer.set_remote_session_id([7; 8]);
        spoofer.reliable.receive(0, Bytes::new()).unwrap(); // "ACK" packet 0
        let forged = spoofer
            .create_control_packets(Bytes::from_static(b"forged hello"))
            .unwrap();
        server.process_packet(&forged[0]).unwrap();
        let flight = server
            .create_control_packets(Bytes::from_static(b"server flight"))
            .unwrap();
        assert!(flight.is_empty(), "TLS data sent to an unconfirmed peer");
        assert!(server.get_retransmits().is_empty(), "reflection");

        // Once the real client ACKs the response with our session ID, the
        // queued flight is released and retransmitted on the timer
        client.process_packet(&response).unwrap();
        let ack = client.create_ack_packet().unwrap();
        server.process_packet(&ack).unwrap();
        assert_eq!(server.take_queued_control_packets().unwrap().len(), 1);
        assert_eq!(server.get_retransmits().len(), 1);
    }

    #[test]
    fn repeated_hard_reset_is_reacked_and_a_new_session_id_is_recognised() {
        let instant = ReliableConfig {
            initial_rto: Duration::ZERO,
            max_rto: Duration::ZERO,
            ..ReliableConfig::default()
        };
        let mut client = ProtocolSession::with_reliable_config(CipherSuite::default(), instant);
        client.peer_confirmed = true; // a client session
        let mut server = ProtocolSession::new_server(CipherSuite::default());
        let hard_reset = client.create_hard_reset_client().unwrap();
        server.process_packet(&hard_reset).unwrap();
        // The response (carrying the only ACK of the hard reset) is lost
        let _lost = server.create_hard_reset_response().unwrap();

        // The client retries; the resent response ACKs its hard reset again
        let retry = client.get_retransmits().remove(0);
        assert!(matches!(
            server.process_packet(&retry).unwrap(),
            ProcessedPacket::RepeatedHardReset
        ));
        let resend = server.resend_hard_reset_response().unwrap();
        match Packet::parse(&resend, false).unwrap() {
            Packet::Control(ctrl) => assert_eq!(ctrl.acks, vec![0]),
            Packet::Data(_) => panic!("not a control packet"),
        }

        // Without tls-auth, a hard reset with another session ID cannot be
        // told from a spoofed one: it does not replace the session
        let mut restarted = ProtocolSession::new_client(CipherSuite::default());
        let fresh = restarted.create_hard_reset_client().unwrap();
        assert!(matches!(
            server.process_packet(&fresh).unwrap(),
            ProcessedPacket::None
        ));
    }

    #[test]
    fn authenticated_restart_replaces_the_session_but_replays_do_not() {
        let key = || corevpn_crypto::HmacAuth::from_single_key([7u8; 32]);
        let client = || {
            let mut client = ProtocolSession::new_client(CipherSuite::default());
            client.set_tls_auth(key());
            client
        };
        let mut server = ProtocolSession::new_server(CipherSuite::default());
        server.set_tls_auth(key());
        let mut first = client();
        server
            .process_packet(&first.create_hard_reset_client().unwrap())
            .unwrap();
        let response = server.create_hard_reset_response().unwrap();
        // Advance the session's tls-auth packet IDs past the restarted
        // client's
        first.process_packet(&response).unwrap();
        server
            .process_packet(&first.create_ack_packet().unwrap())
            .unwrap();
        for packet in first
            .create_control_packets(Bytes::from(vec![0u8; 3000]))
            .unwrap()
        {
            server.process_packet(&packet).unwrap();
        }

        // The restarted client's hard reset (packet ID 1 again) is not
        // rejected as a replay, and replaces the session
        let restarted = client().create_hard_reset_client().unwrap();
        assert!(matches!(
            server.process_packet(&restarted).unwrap(),
            ProcessedPacket::NewSessionHardReset
        ));

        // One from a session started before this one (a captured packet
        // replayed) does not
        server.remote_start_time = Some(u32::MAX);
        assert!(matches!(
            server.process_packet(&restarted).unwrap(),
            ProcessedPacket::None
        ));
    }

    #[test]
    fn hard_reset_response_resend_is_rewrapped_and_stops_once_acked() {
        let key = || corevpn_crypto::HmacAuth::from_single_key([7u8; 32]);
        let mut client = ProtocolSession::new_client(CipherSuite::default());
        let mut server = ProtocolSession::new_server(CipherSuite::default());
        client.set_tls_auth(key());
        server.set_tls_auth(key());
        server
            .process_packet(&client.create_hard_reset_client().unwrap())
            .unwrap();
        let first = server.create_hard_reset_response().unwrap();
        let resend = server.resend_hard_reset_response().unwrap();
        assert_ne!(
            first, resend,
            "a byte-identical resend is a tls-auth replay"
        );

        // The client accepts both copies (no ReplayDetected) ...
        client.process_packet(&first).unwrap();
        client.process_packet(&resend).unwrap();
        // ... and once its ACK arrives there is nothing left to resend
        let ack = client.create_ack_packet().unwrap();
        server.process_packet(&ack).unwrap();
        assert!(server.resend_hard_reset_response().is_none());
    }

    #[test]
    fn retransmits_keep_the_packet_type_and_give_up_eventually() {
        let config = ReliableConfig {
            initial_rto: Duration::ZERO,
            max_rto: Duration::ZERO,
            max_retransmits: 3,
            ..ReliableConfig::default()
        };
        let mut client = ProtocolSession::with_reliable_config(CipherSuite::default(), config);
        client.peer_confirmed = true; // a client session (it chose its server)
        client.create_hard_reset_client().unwrap();

        for _ in 0..3 {
            let retransmits = client.get_retransmits();
            assert_eq!(retransmits.len(), 1);
            match Packet::parse(&retransmits[0], false).unwrap() {
                Packet::Control(ctrl) => {
                    assert_eq!(ctrl.header.opcode, OpCode::HardResetClientV2)
                }
                Packet::Data(_) => panic!("hard reset resent as data"),
            }
        }
        assert!(!client.has_failed());
        assert!(client.get_retransmits().is_empty());
        assert!(client.has_failed());
    }

    #[test]
    fn test_session_creation() {
        let session = ProtocolSession::new_server(CipherSuite::ChaCha20Poly1305);
        assert_eq!(session.state(), ProtocolState::Initial);
        assert!(session.remote_session_id().is_none());
    }

    #[test]
    fn test_hard_reset() {
        let mut session = ProtocolSession::new_server(CipherSuite::ChaCha20Poly1305);

        // Simulate receiving hard reset from client
        let hard_reset = [
            0x38, // opcode=7 (HardResetClientV2), key_id=0
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // session_id
            0x00, // ack_count = 0
            0x00, 0x00, 0x00, 0x00, // message_packet_id = 0
        ];

        let result = session.process_packet(&hard_reset).unwrap();
        matches!(result, ProcessedPacket::HardReset { .. });
        assert_eq!(session.state(), ProtocolState::TlsHandshake);
    }

    #[test]
    fn test_hard_reset_response_has_packet_id() {
        let mut session = ProtocolSession::new_server(CipherSuite::ChaCha20Poly1305);

        // Process client hard reset first
        let hard_reset = [
            0x38, // opcode=7 (HardResetClientV2), key_id=0
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // session_id
            0x00, // ack_count = 0
            0x00, 0x00, 0x00, 0x00, // message_packet_id = 0
        ];
        session.process_packet(&hard_reset).unwrap();

        // Create response and verify it contains message_packet_id
        let response = session.create_hard_reset_response().unwrap();

        // Response format (no tls-auth):
        // [0]    opcode + key_id (HardResetServerV2 = 0x40)
        // [1-8]  session_id (8 bytes)
        // [9]    ack_count (should be 1 - ACK of client's packet 0)
        // [10-13] ack_id[0] (4 bytes, value 0)
        // [14-21] remote_session_id (8 bytes)
        // [22-25] message_packet_id (4 bytes, value 0)
        assert!(
            response.len() >= 26,
            "Response too short: {} bytes",
            response.len()
        );

        // Verify opcode is HardResetServerV2 (opcode=8, key_id=0 → 0x40)
        assert_eq!(response[0], 0x40);

        // Verify ack_count = 1 (ACK of client's hard reset)
        assert_eq!(response[9], 1);

        // Verify ACK'd packet_id = 0
        let ack_id = u32::from_be_bytes(response[10..14].try_into().unwrap());
        assert_eq!(ack_id, 0);

        // Verify message_packet_id = 0 (first outgoing packet)
        let msg_pid = u32::from_be_bytes(response[22..26].try_into().unwrap());
        assert_eq!(msg_pid, 0);
    }
}

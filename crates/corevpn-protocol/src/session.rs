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
}

/// Protocol session
pub struct ProtocolSession {
    /// Local session ID
    local_session_id: SessionIdBytes,
    /// Remote session ID
    remote_session_id: Option<SessionIdBytes>,
    /// Current protocol state
    state: ProtocolState,
    /// Key ID of the control channel (the key being negotiated during a
    /// renegotiation)
    current_key_id: KeyId,
    /// Key ID data is encrypted with (changes once a renegotiated key is
    /// installed)
    data_key_id: KeyId,
    /// A renegotiated key that decrypts already but is not yet used for
    /// sending: the peer may not have it until it has ACKed our
    /// key_method (see [`Self::activate_pending_key`])
    pending_data_key: Option<KeyId>,
    /// When the current renegotiation started
    rekey_started: Option<Instant>,
    /// The key replaced by a renegotiation and when: it still decrypts for
    /// [`LAME_DUCK_WINDOW`] (packets in flight), then it is dropped
    lame_duck: Option<(KeyId, Instant)>,
    /// Packet IDs to acknowledge on a key a renegotiation replaced (the
    /// peer still retransmits what it sent on it), per key (at most four:
    /// key IDs other than the current one that can still be in flight)
    stale_acks: Vec<(KeyId, Vec<u32>)>,
    /// Reliable transport for control channel (one sequence per key, as in
    /// OpenVPN: a renegotiation starts a new one)
    reliable: ReliableTransport,
    /// Its configuration, for the transport of a renegotiated key
    reliable_config: ReliableConfig,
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
    /// No renegotiation may start (e.g. the session was refused): soft
    /// resets are only acknowledged, their ACKs still processed
    renegotiation_refused: bool,
    /// Control payload bytes delivered in order before the peer was
    /// confirmed (bounded with what is buffered: see `process_packet`)
    unconfirmed_received: usize,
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
            data_key_id: KeyId::default(),
            pending_data_key: None,
            rekey_started: None,
            lame_duck: None,
            stale_acks: Vec::new(),
            reliable: ReliableTransport::new(config.clone()),
            reliable_config: config,
            tls_reassembler: TlsRecordReassembler::new(65536),
            data_channels: Default::default(),
            peer_id: None,
            use_tls_auth: false,
            tls_auth_key: None,
            replay_window: ReplayWindow::new(),
            tls_auth_packet_id: 1, // OpenVPN packet IDs start at 1 (0 is invalid)
            created_at: Instant::now(),
            last_activity: Instant::now(),
            cipher_suite,
            send_queue: std::collections::VecDeque::new(),
            reliable_opcodes: std::collections::HashMap::new(),
            peer_confirmed: false,
            renegotiation_refused: false,
            unconfirmed_received: 0,
        }
    }

    /// Create a new client-side session
    pub fn new_client(cipher_suite: CipherSuite) -> Self {
        Self::new_client_with_reliable_config(cipher_suite, ReliableConfig::default())
    }

    /// A client-side session with custom reliable-transport settings (e.g.
    /// its send window)
    pub fn new_client_with_reliable_config(
        cipher_suite: CipherSuite,
        config: ReliableConfig,
    ) -> Self {
        let mut session = Self::with_reliable_config(cipher_suite, config);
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
            // It may be spoofed or replayed: the server starts it as a
            // separate, provisional session that replaces this one only once
            // its TLS handshake authenticates a client certificate.
            return Ok(ProcessedPacket::NewSessionHardReset);
        }

        // Every other control packet must carry the peer's session ID: a
        // packet that does not (spoofed, or for another session at this
        // address) must not reach the reliable layer, the TLS stream or the
        // tls-auth replay window
        if self.remote_session_id.is_some() && ctrl.header.session_id != self.remote_session_id {
            return Err(ProtocolError::InvalidSessionId);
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
        // ACKs for a replaced key's sequence would match unrelated packet
        // IDs of the current one, so only the current key's count.
        if !ctrl.acks.is_empty()
            && ctrl.remote_session_id == Some(self.local_session_id)
            && ctrl.header.key_id == self.current_key_id
        {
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
                // first one, or our response, was lost). Re-ACK it: our
                // response may have carried the only ACK. Only an ID already
                // received: any other would take the place of the control
                // packet due there.
                if let Some(packet_id) = ctrl.message_packet_id {
                    if packet_id < self.reliable.next_expected() {
                        let _ = self.reliable.receive(packet_id, Bytes::new())?;
                    }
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
                // ACK the server's hard reset via reliable transport (again,
                // for a resent one: our ACK was lost; only an ID already
                // received, so it cannot take a control packet's place)
                if let Some(packet_id) = ctrl.message_packet_id {
                    if self.state == ProtocolState::Initial
                        || packet_id < self.reliable.next_expected()
                    {
                        let _ = self.reliable.receive(packet_id, Bytes::new())?;
                    }
                }
                if self.state != ProtocolState::Initial {
                    // A resent response: the session is already past it
                    return Ok(ProcessedPacket::None);
                }

                // Server response to hard reset
                if let Some(remote_sid) = ctrl.header.session_id {
                    self.remote_session_id = Some(remote_sid);
                }
                self.state = ProtocolState::TlsHandshake;

                Ok(ProcessedPacket::HardResetAck)
            }
            OpCode::ControlV1 if ctrl.header.key_id != self.current_key_id => {
                // A late packet for a key that a renegotiation replaced: its
                // payload is no longer needed, but the peer retransmits it
                // until it is acknowledged (with that key's ID)
                let old_key = ctrl.header.key_id;
                let recent = old_key == self.data_key_id
                    || self.lame_duck.is_some_and(|(k, _)| k == old_key);
                if let (true, Some(packet_id)) = (recent, ctrl.message_packet_id) {
                    self.queue_stale_ack(old_key, packet_id);
                }
                Ok(ProcessedPacket::None)
            }
            OpCode::ControlV1 => {
                // TLS data
                if let Some(packet_id) = ctrl.message_packet_id {
                    // Until the peer proves it receives our packets (anyone
                    // can spoof its address), hold little: packets within
                    // one send window, and everything received (delivered,
                    // which the caller holds until confirmation, or
                    // buffered out of order) bounded. Others are dropped
                    // without an ACK; a real peer resends them.
                    // A retransmit of a packet already received is re-ACKed
                    // (our ACK may have been lost); it holds nothing
                    if !self.peer_confirmed && packet_id < self.reliable.next_expected() {
                        let _ = self.reliable.receive(packet_id, Bytes::new())?;
                        return Ok(ProcessedPacket::None);
                    }
                    if !self.peer_confirmed
                        && (packet_id.wrapping_sub(self.reliable.next_expected())
                            >= UNCONFIRMED_WINDOW
                            || self.unconfirmed_received
                                + self.reliable.buffered_bytes()
                                + ctrl.payload.len()
                                > UNCONFIRMED_RECORD_LIMIT)
                    {
                        return Ok(ProcessedPacket::None);
                    }
                    // Extract after each chunk: a filled gap can release
                    // more buffered data than the reassembler holds at once
                    let mut records = Vec::new();
                    for data in self.reliable.receive(packet_id, ctrl.payload.clone())? {
                        if !self.peer_confirmed {
                            self.unconfirmed_received += data.len();
                        }
                        self.tls_reassembler.add(&data)?;
                        records.extend(self.tls_reassembler.extract_records());
                    }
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
            OpCode::SoftResetV1 if ctrl.header.key_id == self.current_key_id => {
                // A retry of the soft reset being handled (already received,
                // so below the next expected ID): re-ACK it. Any other ID
                // would take the place of the control packet due there.
                if let Some(packet_id) = ctrl.message_packet_id {
                    if packet_id < self.reliable.next_expected() {
                        let _ = self.reliable.receive(packet_id, Bytes::new())?;
                    }
                }
                Ok(ProcessedPacket::None)
            }
            OpCode::SoftResetV1 => {
                // Key renegotiation: a new TLS session and key exchange for
                // the new key ID, on a new reliable sequence. The current
                // key keeps carrying data until the new one is installed.
                // (Also while renegotiating: a client whose renegotiation
                // failed retries with the next key ID)
                // Only the next key ID (as OpenVPN assigns them: 1..=7, then
                // wrapping past 0) starts one: a delayed retransmit of an
                // older soft reset must not restart a renegotiation or
                // overwrite a key still in use (data or lame duck).
                let mut next = self.current_key_id.next();
                if next == KeyId::default() {
                    next = next.next();
                }
                let in_use = ctrl.header.key_id == self.data_key_id
                    || self
                        .lame_duck
                        .is_some_and(|(key, _)| key == ctrl.header.key_id);
                if !self.carries_data()
                    || ctrl.header.key_id != next
                    || in_use
                    || self.renegotiation_refused
                {
                    // Before the session carries data (e.g. during an OAuth
                    // login) a renegotiation cannot start, and a delayed
                    // retransmit of an older renegotiation's soft reset is
                    // harmless: acknowledged (with its key ID, so the peer
                    // stops resending it) and ignored
                    if let Some(packet_id) = ctrl.message_packet_id {
                        self.queue_stale_ack(ctrl.header.key_id, packet_id);
                    }
                    return Ok(ProcessedPacket::None);
                }
                // A key whose key_method the peer already ACKed is in use
                // by the peer (we only start sending with it lazily):
                // activate it before this key's reliable state is replaced
                self.activate_pending_key();
                self.current_key_id = ctrl.header.key_id;
                self.reliable = ReliableTransport::new(self.reliable_config.clone());
                self.reliable_opcodes.clear();
                self.send_queue.clear();
                self.tls_reassembler = TlsRecordReassembler::new(65536);
                if let Some(packet_id) = ctrl.message_packet_id {
                    let _ = self.reliable.receive(packet_id, Bytes::new())?;
                }
                // A pending key still not activated (see above) was never
                // completed and must not keep decrypting
                if let Some(abandoned) = self.pending_data_key.take() {
                    self.data_channels[abandoned.0 as usize] = None;
                }
                self.rekey_started = Some(Instant::now());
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

        // Retire a replaced key once its window has passed
        if let Some((old, since)) = self.lame_duck {
            if since.elapsed() > LAME_DUCK_WINDOW {
                self.data_channels[old.0 as usize] = None;
                self.lame_duck = None;
            }
        }
        let key_id = packet.key_id.0 as usize;
        if let Some(channel) = &mut self.data_channels[key_id] {
            let decrypted = channel.decrypt(&packet)?;
            // Data on the renegotiated key (authenticated by decrypting)
            // proves the peer has it, even if its ACK of our key_method
            // was lost: send with it too
            if self.pending_data_key == Some(packet.key_id) {
                self.promote_pending_key();
            }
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
    /// the link MTU. We use 1100 bytes to leave room for, at most:
    /// - 1 byte opcode + 8 bytes session_id
    /// - 32 bytes HMAC-SHA256 + 8 bytes packet_id and time (tls-auth)
    /// - 1 byte ACK count + 4 bytes per ACK
    ///   ([`ReliableTransport::MAX_ACKS_PER_PACKET`], 8) + 8 bytes
    ///   remote_session_id
    /// - 4 bytes message_packet_id
    /// - 40 bytes IPv6 header (20 for IPv4) + 8 bytes UDP header
    ///
    /// Overhead at most 94 + 48 bytes: 1100 + 142 = 1242 bytes, within
    /// the 1280-byte IPv6 minimum MTU (see the test below)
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
            return Err(ProtocolError::ControlChannelFull(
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

    /// Acknowledge a packet on a key other than the current one (with that
    /// key's ID), at the next ACK opportunity
    fn queue_stale_ack(&mut self, key: KeyId, packet_id: u32) {
        let index = match self
            .stale_acks
            .iter()
            .position(|(queued, _)| *queued == key)
        {
            Some(index) => index,
            None => {
                if self.stale_acks.len() >= 4 {
                    return;
                }
                self.stale_acks.push((key, Vec::new()));
                self.stale_acks.len() - 1
            }
        };
        let acks = &mut self.stale_acks[index].1;
        if !acks.contains(&packet_id) && acks.len() < ReliableTransport::MAX_ACKS_PER_PACKET {
            acks.push(packet_id);
        }
    }

    /// Create an ACK packet
    pub fn create_ack_packet(&mut self) -> Option<Bytes> {
        let mut key_id = self.current_key_id;
        let mut acks = self.reliable.get_acks();
        if acks.is_empty() {
            // Then any ACKs owed on a replaced key
            if self.stale_acks.is_empty() {
                return None;
            }
            let (key, stale) = self.stale_acks.remove(0);
            key_id = key;
            acks = stale;
        }

        let packet = crate::packet::ControlPacketData {
            header: crate::PacketHeader {
                opcode: OpCode::AckV1,
                key_id,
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
    ///
    /// They are installed for the control channel's key ID and used for
    /// sending from now on. A key they replace (renegotiation) still
    /// decrypts for [`LAME_DUCK_WINDOW`].
    pub fn install_keys(&mut self, key_material: &KeyMaterial, is_server: bool) {
        let key_id = self.current_key_id;
        let idx = key_id.0 as usize;
        if key_id != self.data_key_id && self.data_channels[self.data_key_id.0 as usize].is_some() {
            // Renegotiation: send with it once the peer has it
            self.pending_data_key = Some(key_id);
        } else {
            self.data_key_id = key_id;
        }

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
        self.activate_pending_key();
        let idx = self.data_key_id.0 as usize;
        if let Some(channel) = &mut self.data_channels[idx] {
            let packet = channel.encrypt(data)?;
            Ok(packet.serialize().freeze())
        } else {
            Err(ProtocolError::KeyNotAvailable(self.data_key_id.0))
        }
    }

    /// Start sending with a renegotiated key once the peer has ACKed
    /// everything we sent for it (our key_method included): before that it
    /// could not decrypt it. The replaced key decrypts for
    /// [`LAME_DUCK_WINDOW`] more; an older replaced key is retired now.
    fn activate_pending_key(&mut self) {
        if self.pending_data_key.is_none() || self.has_unacked_control_data() {
            return;
        }
        self.promote_pending_key();
    }

    /// Send with the pending key from now on (see
    /// [`Self::activate_pending_key`])
    fn promote_pending_key(&mut self) {
        let Some(key_id) = self.pending_data_key else {
            return;
        };
        if let Some((older, _)) = self.lame_duck.take() {
            if older != key_id {
                self.data_channels[older.0 as usize] = None;
            }
        }
        self.lame_duck = Some((self.data_key_id, Instant::now()));
        self.data_key_id = key_id;
        self.pending_data_key = None;
    }

    /// Whether data flows (established, or renegotiating on the current key)
    pub fn carries_data(&self) -> bool {
        matches!(
            self.state,
            ProtocolState::Established | ProtocolState::Rekeying
        )
    }

    /// How long the current renegotiation has been running, if one is
    pub fn rekeying_for(&self) -> Option<Duration> {
        if self.state != ProtocolState::Rekeying {
            return None;
        }
        self.rekey_started.map(|since| since.elapsed())
    }

    /// Answer a renegotiation's soft reset (sent reliably, for the new key)
    pub fn create_soft_reset_response(&mut self) -> Result<Bytes> {
        let (packet_id, data) = self.reliable.send(Bytes::new())?;
        self.reliable_opcodes.insert(packet_id, OpCode::SoftResetV1);
        Ok(self.rebuild_reliable_packet(packet_id, data))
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
        // Hard resets always use key 0; everything else the control key
        let key_id = if opcode.is_hard_reset() {
            KeyId::default()
        } else {
            self.current_key_id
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

    /// Start no more renegotiations (e.g. for a refused session, which must
    /// keep its reliable layer to deliver the refusal): a soft reset is then
    /// acknowledged and ignored, while the ACKs it carries are processed
    pub fn refuse_renegotiation(&mut self) {
        self.renegotiation_refused = true;
    }

    /// Check if we should send an ACK
    pub fn should_send_ack(&self) -> bool {
        self.reliable.should_send_ack() || !self.stale_acks.is_empty()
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
}

/// How long a key replaced by a renegotiation still decrypts (as OpenVPN's
/// default transition window)
pub const LAME_DUCK_WINDOW: Duration = Duration::from_secs(60);

/// Most control data accepted from a peer that has not yet confirmed it
/// receives our packets (a ClientHello, even with post-quantum key shares,
/// is far smaller). Callers holding its TLS records until confirmation
/// never hold more than this.
const UNCONFIRMED_RECORD_LIMIT: usize = 16 * 1024;

/// Packets ahead of the next expected one accepted from an unconfirmed peer
/// (one send window: a reordered first flight still completes)
const UNCONFIRMED_WINDOW: u32 = 8;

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
    /// A hard reset with a different session ID: a restarted client, or a
    /// spoofed or replayed packet. It starts a new session, which must not
    /// replace this one before it authenticates.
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
        assert!(matches!(
            server.process_packet(&forged[0]),
            Err(ProtocolError::InvalidSessionId)
        ));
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

        // A hard reset with another session ID belongs to a new session
        let mut restarted = ProtocolSession::new_client(CipherSuite::default());
        let fresh = restarted.create_hard_reset_client().unwrap();
        assert!(matches!(
            server.process_packet(&fresh).unwrap(),
            ProcessedPacket::NewSessionHardReset
        ));
    }

    #[test]
    fn restarted_client_is_not_rejected_as_a_replay() {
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

        // The restarted client's hard reset (tls-auth packet ID 1 again) is
        // not rejected by the old session's replay window
        let restarted = client().create_hard_reset_client().unwrap();
        assert!(matches!(
            server.process_packet(&restarted).unwrap(),
            ProcessedPacket::NewSessionHardReset
        ));
    }

    /// A client and server past the hard reset, with data keys installed
    fn established_pair() -> (ProtocolSession, ProtocolSession) {
        let km = KeyMaterial::from_openvpn_key2_block(&[3u8; 256]);
        let mut client = ProtocolSession::new_client(CipherSuite::default());
        let mut server = ProtocolSession::new_server(CipherSuite::default());
        server
            .process_packet(&client.create_hard_reset_client().unwrap())
            .unwrap();
        client
            .process_packet(&server.create_hard_reset_response().unwrap())
            .unwrap();
        server
            .process_packet(&client.create_ack_packet().unwrap())
            .unwrap();
        client.install_keys(&km, false);
        server.install_keys(&km, true);
        client.set_state(ProtocolState::Established);
        server.set_state(ProtocolState::Established);
        (client, server)
    }

    #[test]
    fn data_on_a_pending_key_activates_it() {
        let (mut client, mut server) = established_pair();
        // Renegotiation to key 1: the server installs it but still has
        // control data unacknowledged (its key_method's ACK was lost)
        let km = KeyMaterial::from_openvpn_key2_block(&[5u8; 256]);
        server.current_key_id = KeyId(1);
        server.install_keys(&km, true);
        server
            .create_control_packets(Bytes::from_static(b"key method"))
            .unwrap();
        assert_eq!(server.pending_data_key, Some(KeyId(1)));
        // The client has it and sends on it
        client.current_key_id = KeyId(1);
        client.install_keys(&km, false);
        client.data_key_id = KeyId(1);
        client.pending_data_key = None;
        let packet = client.encrypt_data(b"tunnel").unwrap();
        assert!(matches!(
            server.process_packet(&packet).unwrap(),
            ProcessedPacket::Data(_)
        ));
        assert_eq!(server.data_key_id, KeyId(1), "sends with it");
        assert_eq!(server.pending_data_key, None);
        // So a renegotiation starting now does not wipe it
        assert!(server.data_channels[1].is_some());
    }

    #[test]
    fn late_control_packets_on_the_old_key_are_acked_with_that_key() {
        let (mut client, mut server) = established_pair();
        // Sent on key 0 just before the renegotiation (and still pending)
        let late = client
            .create_control_packets(Bytes::from_static(b"late"))
            .unwrap();
        assert_eq!(late.len(), 1);

        client.current_key_id = KeyId(1);
        client.reliable = ReliableTransport::new(ReliableConfig::default());
        let soft_reset = client.create_soft_reset_response().unwrap();
        server.process_packet(&soft_reset).unwrap();
        let _ = server.create_soft_reset_response().unwrap();

        assert!(matches!(
            server.process_packet(&late[0]).unwrap(),
            ProcessedPacket::None
        ));
        assert!(server.should_send_ack());
        let late_id = match Packet::parse(&late[0], false).unwrap() {
            Packet::Control(ctrl) => ctrl.message_packet_id.unwrap(),
            _ => unreachable!(),
        };
        match Packet::parse(&server.create_ack_packet().unwrap(), false).unwrap() {
            Packet::Control(ack) => {
                assert_eq!(ack.header.opcode, OpCode::AckV1);
                assert_eq!(ack.header.key_id, KeyId(0));
                assert_eq!(ack.acks, vec![late_id]);
            }
            _ => panic!("expected an ACK"),
        }
        assert!(server.create_ack_packet().is_none());
    }

    /// A ControlV1 packet from `client` with `len` bytes of payload
    fn control_packet(client: &ProtocolSession, packet_id: u32, len: usize) -> Bytes {
        Packet::Control(crate::packet::ControlPacketData {
            header: crate::PacketHeader {
                opcode: OpCode::ControlV1,
                key_id: KeyId::default(),
                session_id: Some(*client.local_session_id()),
                hmac: None,
                packet_id: None,
                timestamp: None,
            },
            remote_session_id: None,
            acks: Vec::new(),
            message_packet_id: Some(packet_id),
            payload: Bytes::from(vec![0x17; len]),
        })
        .serialize()
        .freeze()
    }

    #[test]
    fn unconfirmed_peers_cannot_send_much_in_order() {
        let mut client = ProtocolSession::new_client(CipherSuite::default());
        let mut server = ProtocolSession::new_server(CipherSuite::default());
        server
            .process_packet(&client.create_hard_reset_client().unwrap())
            .unwrap();
        let mut accepted = 0;
        for _ in 0..20 {
            let id = server.reliable.next_expected();
            server
                .process_packet(&control_packet(&client, id, 2000))
                .unwrap();
            if server.reliable.next_expected() == id {
                // Refused: not ACKed, so a real peer resends it
                assert!(!server.reliable.get_acks().contains(&id));
                break;
            }
            accepted += 2000;
        }
        assert!(accepted <= UNCONFIRMED_RECORD_LIMIT);
        assert!(accepted + 2000 > UNCONFIRMED_RECORD_LIMIT);
    }

    #[test]
    fn stale_acks_are_kept_per_key() {
        let (_, mut session) = established_pair();
        while session.create_ack_packet().is_some() {}
        session.queue_stale_ack(KeyId(1), 5);
        session.queue_stale_ack(KeyId(2), 7);
        let mut sent = Vec::new();
        while let Some(packet) = session.create_ack_packet() {
            match Packet::parse(&packet, false).unwrap() {
                Packet::Control(ack) => sent.push((ack.header.key_id, ack.acks)),
                _ => panic!("expected an ACK"),
            }
        }
        assert_eq!(sent, vec![(KeyId(1), vec![5]), (KeyId(2), vec![7])]);
    }

    #[test]
    fn unconfirmed_peers_cannot_fill_the_reorder_buffer() {
        let mut client = ProtocolSession::new_client(CipherSuite::default());
        let mut server = ProtocolSession::new_server(CipherSuite::default());
        server
            .process_packet(&client.create_hard_reset_client().unwrap())
            .unwrap();
        assert!(!server.peer_confirmed());
        let control = |packet_id: u32| control_packet(&client, packet_id, 1000);
        let ahead = server.reliable.next_expected() + UNCONFIRMED_WINDOW;
        assert!(matches!(
            server.process_packet(&control(ahead)).unwrap(),
            ProcessedPacket::None
        ));
        assert_eq!(server.reliable.buffered_bytes(), 0);
        assert!(!server.reliable.get_acks().contains(&ahead), "not ACKed");
        // Within the window it is buffered (a reordered first flight)
        server.process_packet(&control(ahead - 1)).unwrap();
        assert_eq!(server.reliable.buffered_bytes(), 1000);
    }

    #[test]
    fn unconfirmed_peers_retransmits_are_reacked() {
        let mut client = ProtocolSession::new_client(CipherSuite::default());
        let mut server = ProtocolSession::new_server(CipherSuite::default());
        server
            .process_packet(&client.create_hard_reset_client().unwrap())
            .unwrap();
        assert!(!server.peer_confirmed());
        let first = server.reliable.next_expected();
        let packet = control_packet(&client, first, 100);
        server.process_packet(&packet).unwrap();
        while !server.reliable.get_acks().is_empty() {}
        // Our ACK was lost: its retransmit is ACKed again
        server.process_packet(&packet).unwrap();
        assert!(server.reliable.get_acks().contains(&first));
        assert!(!server.peer_confirmed());
    }

    #[test]
    fn resent_hard_reset_response_is_acked_without_rewinding() {
        let mut client = ProtocolSession::new_client(CipherSuite::default());
        let mut server = ProtocolSession::new_server(CipherSuite::default());
        server
            .process_packet(&client.create_hard_reset_client().unwrap())
            .unwrap();
        let response = server.create_hard_reset_response().unwrap();
        assert!(matches!(
            client.process_packet(&response).unwrap(),
            ProcessedPacket::HardResetAck
        ));
        while client.create_ack_packet().is_some() {}
        client.set_state(ProtocolState::Established);
        // Our ACK was lost: the server resends its response
        assert!(matches!(
            client.process_packet(&response).unwrap(),
            ProcessedPacket::None
        ));
        assert_eq!(client.state(), ProtocolState::Established);
        assert!(client.create_ack_packet().is_some(), "re-ACKed");
    }

    #[test]
    fn refused_sessions_ack_soft_resets_without_renegotiating() {
        let (mut client, mut server) = established_pair();
        // The client renegotiates key 1; the server answers on key 1, then
        // refuses (e.g. another certificate name), its refusal in flight
        client.current_key_id = KeyId(1);
        client.reliable = ReliableTransport::new(ReliableConfig::default());
        let soft_reset = client.create_soft_reset_response().unwrap();
        server.process_packet(&soft_reset).unwrap();
        assert_eq!(server.current_key_id, KeyId(1));
        let refusal = server
            .create_control_packets(Bytes::from_static(b"AUTH_FAILED"))
            .unwrap();
        server.refuse_renegotiation();
        for packet in &refusal {
            client.process_packet(packet).unwrap();
        }
        assert!(server.reliable.has_pending());

        // The client's soft reset retransmit carries its ACK of the refusal
        let mut retransmit = match Packet::parse(&soft_reset, false).unwrap() {
            Packet::Control(ctrl) => ctrl,
            _ => unreachable!(),
        };
        retransmit.acks = client.reliable.get_acks();
        retransmit.remote_session_id = Some(*server.local_session_id());
        let retransmit = Packet::Control(retransmit).serialize().freeze();
        assert!(matches!(
            server.process_packet(&retransmit).unwrap(),
            ProcessedPacket::None
        ));
        assert!(!server.reliable.has_pending(), "refusal delivered");

        // A soft reset for the next key starts nothing
        client.current_key_id = KeyId(2);
        client.reliable = ReliableTransport::new(ReliableConfig::default());
        let next = client.create_soft_reset_response().unwrap();
        assert!(matches!(
            server.process_packet(&next).unwrap(),
            ProcessedPacket::None
        ));
        assert_eq!(server.current_key_id, KeyId(1));
    }

    #[test]
    fn control_packets_fit_the_ipv6_minimum_mtu() {
        let overhead = 1 + 8 // opcode, session ID
            + 32 + 8 // tls-auth HMAC, packet ID and time
            + 1 + 4 * ReliableTransport::MAX_ACKS_PER_PACKET + 8 // ACKs
            + 4 // message packet ID
            + 40 + 8; // IPv6, UDP
        assert!(ProtocolSession::MAX_CONTROL_PAYLOAD + overhead <= 1280);
    }

    /// A packet `opcode` forged from `data` (the sender's next control
    /// packet, so with its message ID), without payload
    fn forged_as(data: &Bytes, opcode: OpCode) -> Bytes {
        let mut forged = match Packet::parse(data, false).unwrap() {
            Packet::Control(ctrl) => ctrl,
            _ => unreachable!(),
        };
        forged.header.opcode = opcode;
        forged.payload = Bytes::new();
        Packet::Control(forged).serialize().freeze()
    }

    #[test]
    fn a_repeated_hard_reset_cannot_take_a_control_packets_place() {
        let (mut client, mut server) = established_pair();
        let record = Bytes::from_static(&[0x17, 3, 3, 0, 2, 1, 2]);
        // From the client, to the server
        let next = server.reliable.next_expected();
        let data = client.create_control_packets(record.clone()).unwrap();
        server
            .process_packet(&forged_as(&data[0], OpCode::HardResetClientV2))
            .unwrap();
        assert_eq!(server.reliable.next_expected(), next);
        assert!(matches!(
            server.process_packet(&data[0]).unwrap(),
            ProcessedPacket::TlsData(_)
        ));
        // From the server, to the client
        let next = client.reliable.next_expected();
        let data = server.create_control_packets(record).unwrap();
        client
            .process_packet(&forged_as(&data[0], OpCode::HardResetServerV2))
            .unwrap();
        assert_eq!(client.reliable.next_expected(), next);
        assert!(matches!(
            client.process_packet(&data[0]).unwrap(),
            ProcessedPacket::TlsData(_)
        ));
    }

    #[test]
    fn a_soft_reset_cannot_take_a_control_packets_place() {
        let (mut client, mut server) = established_pair();
        let next = server.reliable.next_expected();
        // The client's next control packet (a TLS record)...
        let data = client
            .create_control_packets(Bytes::from_static(&[0x17, 3, 3, 0, 2, 1, 2]))
            .unwrap();
        // ...and a soft reset on the current key forged with its ID
        let mut forged = match Packet::parse(&data[0], false).unwrap() {
            Packet::Control(ctrl) => ctrl,
            _ => unreachable!(),
        };
        assert_eq!(forged.message_packet_id, Some(next));
        forged.header.opcode = OpCode::SoftResetV1;
        forged.payload = Bytes::new();
        let forged = Packet::Control(forged).serialize().freeze();
        server.process_packet(&forged).unwrap();
        assert_eq!(
            server.reliable.next_expected(),
            next,
            "the ID is still free"
        );
        assert!(matches!(
            server.process_packet(&data[0]).unwrap(),
            ProcessedPacket::TlsData(_)
        ));
    }

    #[test]
    fn soft_reset_before_data_is_acked_and_ignored() {
        let (mut client, mut server) = established_pair();
        // e.g. waiting for an OAuth login
        server.set_state(ProtocolState::KeyExchange);
        client.current_key_id = KeyId(1);
        client.reliable = ReliableTransport::new(ReliableConfig::default());
        let soft_reset = client.create_soft_reset_response().unwrap();
        assert!(matches!(
            server.process_packet(&soft_reset).unwrap(),
            ProcessedPacket::None
        ));
        assert_eq!(server.state(), ProtocolState::KeyExchange);
        assert_eq!(server.current_key_id, KeyId(0));
        match Packet::parse(&server.create_ack_packet().unwrap(), false).unwrap() {
            Packet::Control(ack) => assert_eq!(ack.header.key_id, KeyId(1)),
            _ => panic!("expected an ACK"),
        }
    }

    #[test]
    fn renegotiation_keeps_the_old_key_until_the_new_one_is_installed() {
        let (mut client, mut server) = established_pair();

        // The client starts renegotiating key 1 (a new reliable sequence)
        client.current_key_id = KeyId(1);
        client.reliable = ReliableTransport::new(ReliableConfig::default());
        let soft_reset = client.create_soft_reset_response().unwrap();
        assert!(matches!(
            server.process_packet(&soft_reset).unwrap(),
            ProcessedPacket::SoftReset
        ));
        assert_eq!(server.state(), ProtocolState::Rekeying);

        // The server answers with its soft reset for key 1, ACKing the
        // client's; a retry of the client's is re-ACKed, not restarted
        let answer = server.create_soft_reset_response().unwrap();
        match Packet::parse(&answer, false).unwrap() {
            Packet::Control(ctrl) => {
                assert_eq!(ctrl.header.opcode, OpCode::SoftResetV1);
                assert_eq!(ctrl.header.key_id, KeyId(1));
                assert_eq!(ctrl.acks, vec![0]);
            }
            Packet::Data(_) => panic!("not a control packet"),
        }
        assert!(matches!(
            server.process_packet(&soft_reset).unwrap(),
            ProcessedPacket::None
        ));
        assert_eq!(server.reliable.get_acks(), vec![0]);

        // Data keeps flowing on key 0 during the renegotiation
        let data = client.encrypt_data(b"during").unwrap();
        assert!(matches!(
            server.process_packet(&data).unwrap(),
            ProcessedPacket::Data(_)
        ));

        // Once the new keys are installed the server keeps sending with key 0
        // until the client has ACKed what it sent for key 1 (its
        // key_method), then switches; key 0 still decrypts packets in flight
        server.install_keys(&KeyMaterial::from_openvpn_key2_block(&[5u8; 256]), true);
        assert_eq!(server.encrypt_data(b"old").unwrap()[0] & 0x07, 0);
        server.reliable.process_acks(&[0]); // the client ACKs our soft reset
        assert_eq!(server.encrypt_data(b"new").unwrap()[0] & 0x07, 1);
        let late = client.encrypt_data(b"late").unwrap();
        assert!(matches!(
            server.process_packet(&late).unwrap(),
            ProcessedPacket::Data(_)
        ));
    }

    #[test]
    fn renegotiation_can_restart_and_retires_older_keys() {
        let (mut client, mut server) = established_pair();
        let mut soft_reset = |key: u8| {
            client.current_key_id = KeyId(key);
            client.reliable = ReliableTransport::new(ReliableConfig::default());
            client.create_soft_reset_response().unwrap()
        };
        let rekey = |server: &mut ProtocolSession, packet: Bytes, seed: u8| {
            assert!(matches!(
                server.process_packet(&packet).unwrap(),
                ProcessedPacket::SoftReset
            ));
            server.create_soft_reset_response().unwrap();
            server.install_keys(&KeyMaterial::from_openvpn_key2_block(&[seed; 256]), true);
            server.set_state(ProtocolState::Established);
            server.reliable.process_acks(&[0]);
            server.encrypt_data(b"switch").unwrap();
        };

        // A renegotiation that stalls can be restarted with the next key ID
        let first = soft_reset(1);
        server.process_packet(&first).unwrap();
        assert_eq!(server.state(), ProtocolState::Rekeying);
        assert!(server.rekeying_for().is_some());
        rekey(&mut server, soft_reset(2), 5);
        assert_eq!(server.data_key_id, KeyId(2));
        assert!(server.rekeying_for().is_none());

        // A delayed retransmit of an older soft reset does not restart it,
        // and is ignored rather than an error (which would end the session)
        assert!(matches!(
            server.process_packet(&first).unwrap(),
            ProcessedPacket::None
        ));
        assert_eq!(server.state(), ProtocolState::Established);
        assert_eq!(server.current_key_id, KeyId(2));

        // Two renegotiations within the lame-duck window: the key replaced
        // first is retired, not left decrypting
        rekey(&mut server, soft_reset(3), 6);
        assert_eq!(server.data_key_id, KeyId(3));
        assert!(server.data_channels[0].is_none(), "key 0 retired");
        assert!(server.data_channels[2].is_some(), "key 2 is the lame duck");

        // A completed key not yet used for sending (no data sent since the
        // client ACKed our key_method) is activated, not discarded, when the
        // next renegotiation starts
        server.process_packet(&soft_reset(4)).unwrap();
        server.create_soft_reset_response().unwrap();
        server.install_keys(&KeyMaterial::from_openvpn_key2_block(&[8; 256]), true);
        server.set_state(ProtocolState::Established);
        server.reliable.process_acks(&[0]);
        server.process_packet(&soft_reset(5)).unwrap();
        assert_eq!(server.data_key_id, KeyId(4));
        assert!(server.data_channels[4].is_some(), "completed key 4 kept");
        server.create_soft_reset_response().unwrap();
        server.install_keys(&KeyMaterial::from_openvpn_key2_block(&[9; 256]), true);
        server.set_state(ProtocolState::Established);
        server.reliable.process_acks(&[0]);
        server.encrypt_data(b"switch").unwrap();
        assert_eq!(server.data_key_id, KeyId(5));

        // A key installed but never activated (the client never ACKed our
        // key_method) is cleared when the client restarts with the next key
        server.process_packet(&soft_reset(6)).unwrap();
        server.create_soft_reset_response().unwrap();
        server.install_keys(&KeyMaterial::from_openvpn_key2_block(&[7; 256]), true);
        assert!(server.data_channels[6].is_some());
        server.process_packet(&soft_reset(7)).unwrap();
        assert!(server.data_channels[6].is_none(), "abandoned key 6 cleared");
        assert_eq!(server.data_key_id, KeyId(5));
    }

    #[test]
    fn control_packets_for_another_session_are_dropped() {
        let (_client, mut server) = established_pair();
        let mut stranger = ProtocolSession::new_client(CipherSuite::default());
        let forged = stranger
            .create_control_packets(Bytes::from_static(b"garbage"))
            .unwrap();
        assert!(matches!(
            server.process_packet(&forged[0]),
            Err(ProtocolError::InvalidSessionId)
        ));
        // A soft reset from it cannot start a renegotiation either
        stranger.current_key_id = KeyId(1);
        let soft_reset = stranger.create_soft_reset_response().unwrap();
        assert!(server.process_packet(&soft_reset).is_err());
        assert_eq!(server.state(), ProtocolState::Established);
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

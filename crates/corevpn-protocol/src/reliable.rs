//! Reliable Transport Layer for Control Channel
//!
//! Implements packet acknowledgment and retransmission for the control channel.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use bytes::Bytes;

use crate::{ProtocolError, Result};

/// Configuration for reliable transport
#[derive(Debug, Clone)]
pub struct ReliableConfig {
    /// Initial retransmit timeout
    pub initial_rto: Duration,
    /// Maximum retransmit timeout
    pub max_rto: Duration,
    /// RTO backoff multiplier
    pub rto_backoff: f64,
    /// Maximum retransmit attempts
    pub max_retransmits: u32,
    /// Window size (max outstanding packets)
    pub window_size: u32,
}

impl Default for ReliableConfig {
    fn default() -> Self {
        Self {
            initial_rto: Duration::from_secs(2),
            max_rto: Duration::from_secs(60),
            rto_backoff: 2.0,
            max_retransmits: 10,
            window_size: 8,
        }
    }
}

/// Outgoing packet awaiting acknowledgment
#[derive(Debug)]
struct PendingPacket {
    /// Packet data
    data: Bytes,
    /// Time sent
    sent_at: Instant,
    /// Next retransmit time
    next_retransmit: Instant,
    /// Current RTO
    rto: Duration,
    /// Retransmit count
    retransmits: u32,
}

/// Reliable transport layer
pub struct ReliableTransport {
    /// Configuration
    config: ReliableConfig,
    /// Next packet ID to send
    next_send_id: u32,
    /// Next expected packet ID to receive
    next_recv_id: u32,
    /// Packets awaiting ACK
    pending: BTreeMap<u32, PendingPacket>,
    /// ACKs to send
    pending_acks: VecDeque<u32>,
    /// Out-of-order received packets
    out_of_order: BTreeMap<u32, Bytes>,
    /// A packet ran out of retransmits: the peer is gone
    failed: bool,
    /// Smoothed RTT (for RTO calculation)
    srtt: Option<Duration>,
    /// RTT variation
    rttvar: Duration,
}

impl ReliableTransport {
    /// Create a new reliable transport
    pub fn new(config: ReliableConfig) -> Self {
        Self {
            config,
            next_send_id: 0,
            next_recv_id: 0,
            pending: BTreeMap::new(),
            pending_acks: VecDeque::new(),
            out_of_order: BTreeMap::new(),
            failed: false,
            srtt: None,
            rttvar: Duration::from_millis(500),
        }
    }

    /// Payload of a sent packet still awaiting its ACK
    pub fn pending_data(&self, packet_id: u32) -> Option<Bytes> {
        self.pending.get(&packet_id).map(|p| p.data.clone())
    }

    /// Whether `packet_id` was sent and is still awaiting its ACK
    pub fn is_pending(&self, packet_id: u32) -> bool {
        self.pending.contains_key(&packet_id)
    }

    /// Whether another packet fits in the send window
    ///
    /// Like OpenVPN, the limit is on how far packet IDs run ahead of the
    /// oldest unacknowledged packet, not on how many are unacknowledged: a
    /// receiver drops packets beyond its window from the next ID it expects,
    /// so sending far ahead while an early packet is lost only burns
    /// retransmits.
    pub fn has_send_room(&self) -> bool {
        match self.pending.keys().next() {
            Some(&oldest) => self.next_send_id.wrapping_sub(oldest) < self.config.window_size,
            None => true,
        }
    }

    /// Queue a packet for sending
    ///
    /// Returns the packet ID and the data to send
    pub fn send(&mut self, data: Bytes) -> Result<(u32, Bytes)> {
        // Check window
        if !self.has_send_room() {
            return Err(ProtocolError::ControlChannelFull("send window full".into()));
        }

        let packet_id = self.next_send_id;
        self.next_send_id = self.next_send_id.wrapping_add(1);

        let now = Instant::now();
        let rto = self.calculate_rto();

        self.pending.insert(
            packet_id,
            PendingPacket {
                data: data.clone(),
                sent_at: now,
                next_retransmit: now + rto,
                rto,
                retransmits: 0,
            },
        );

        Ok((packet_id, data))
    }

    /// Maximum number of out-of-order packets to buffer
    const MAX_OUT_OF_ORDER: usize = 100;

    /// ACKs queued beyond which duplicates are not re-ACKed (new packets,
    /// at most MAX_OUT_OF_ORDER + 1 ahead, always are)
    const MAX_PENDING_ACKS: usize = 32;

    /// The packet ID expected next (everything before it was delivered)
    pub fn next_expected(&self) -> u32 {
        self.next_recv_id
    }

    /// Bytes buffered out of order
    pub fn buffered_bytes(&self) -> usize {
        self.out_of_order.values().map(Bytes::len).sum()
    }

    /// Process received packet
    ///
    /// Returns the payloads that are now deliverable in order: this packet
    /// followed by any buffered packets it makes contiguous. Empty if the
    /// packet is out of order (it is buffered) or a duplicate.
    pub fn receive(&mut self, packet_id: u32, data: Bytes) -> Result<Vec<Bytes>> {
        // Control packets carry at most about one MTU of payload (OpenVPN's
        // tls-mtu is 1250 bytes): larger ones are refused, not buffered
        if data.len() > Self::MAX_PAYLOAD {
            return Err(ProtocolError::InvalidPacket(format!(
                "control packet payload of {} bytes",
                data.len()
            )));
        }
        // Only packets within MAX_OUT_OF_ORDER of the next expected one are
        // buffered, which also bounds the buffer (DoS). Packets further
        // ahead could not become contiguous soon, and buffering them would
        // let a spoofer block real reordering: they are dropped without an
        // ACK (the peer resends them). Everything else is ACKed: delivered,
        // buffered, or a duplicate (our earlier ACK may have been lost).
        if packet_id > self.next_recv_id
            && packet_id - self.next_recv_id > Self::MAX_OUT_OF_ORDER as u32
        {
            return Ok(Vec::new());
        }
        // Re-ACKs of duplicates are bounded: a peer replaying many old IDs
        // cannot grow the queue (or delay ACKs of new packets) without end;
        // one it lacks the ACK for resends again
        let duplicate = packet_id < self.next_recv_id;
        if !(duplicate && self.pending_acks.len() >= Self::MAX_PENDING_ACKS)
            && !self.pending_acks.contains(&packet_id)
        {
            self.pending_acks.push_back(packet_id);
        }

        if packet_id == self.next_recv_id {
            // In order - deliver it and everything buffered right after it
            let mut delivered = vec![data];
            self.next_recv_id = self.next_recv_id.wrapping_add(1);
            while let Some(buffered) = self.out_of_order.remove(&self.next_recv_id) {
                delivered.push(buffered);
                self.next_recv_id = self.next_recv_id.wrapping_add(1);
            }
            Ok(delivered)
        } else if packet_id > self.next_recv_id {
            // Out of order - buffer (size limited above to prevent DoS)
            self.out_of_order.insert(packet_id, data);
            Ok(Vec::new())
        } else {
            // Duplicate - ignore
            Ok(Vec::new())
        }
    }

    /// Process received ACKs
    pub fn process_acks(&mut self, acks: &[u32]) {
        let now = Instant::now();

        for &ack_id in acks {
            if let Some(pending) = self.pending.remove(&ack_id) {
                // Update RTT estimate
                if pending.retransmits == 0 {
                    let rtt = now.duration_since(pending.sent_at);
                    self.update_rtt(rtt);
                }
            }
        }
    }

    /// Get ACKs to send
    ///
    /// At most [`Self::MAX_ACKS_PER_PACKET`]; the rest stay queued for the
    /// next packet (OpenVPN rejects packets carrying more).
    pub fn get_acks(&mut self) -> Vec<u32> {
        let n = self.pending_acks.len().min(Self::MAX_ACKS_PER_PACKET);
        self.pending_acks.drain(..n).collect()
    }

    /// Most ACKs one packet carries (OpenVPN's RELIABLE_ACK_SIZE)
    pub const MAX_ACKS_PER_PACKET: usize = 8;

    /// Largest control packet payload accepted
    pub const MAX_PAYLOAD: usize = 2048;

    /// Check if we should send a standalone ACK: whenever any are pending.
    /// ACKs are not delayed, because nothing sends a held ACK later, and a
    /// peer whose send window is full waits for them (a large post-quantum
    /// handshake flight spans more than one window).
    pub fn should_send_ack(&self) -> bool {
        !self.pending_acks.is_empty()
    }

    /// Get packets that need retransmission.
    ///
    /// A packet that has used up `max_retransmits` marks the transport as
    /// failed (see [`Self::has_failed`]); nothing is retransmitted after that.
    pub fn get_retransmits(&mut self) -> Vec<(u32, Bytes)> {
        let now = Instant::now();
        let mut retransmits = Vec::new();
        if self.failed {
            return retransmits;
        }

        for (id, pending) in self.pending.iter_mut() {
            if now >= pending.next_retransmit {
                if pending.retransmits >= self.config.max_retransmits {
                    self.failed = true;
                    return Vec::new();
                }

                retransmits.push((*id, pending.data.clone()));

                // Update for next retransmit
                pending.retransmits += 1;
                pending.rto = Duration::from_secs_f64(
                    (pending.rto.as_secs_f64() * self.config.rto_backoff)
                        .min(self.config.max_rto.as_secs_f64()),
                );
                pending.next_retransmit = now + pending.rto;
            }
        }

        retransmits
    }

    /// Whether a packet went unacknowledged through every retransmit: the
    /// connection should be torn down
    pub fn has_failed(&self) -> bool {
        self.failed
    }

    /// Check if there are pending packets
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Get next timeout (when we need to check for retransmits)
    pub fn next_timeout(&self) -> Option<Duration> {
        self.pending
            .values()
            .map(|p| p.next_retransmit)
            .min()
            .map(|t| t.saturating_duration_since(Instant::now()))
    }

    fn calculate_rto(&self) -> Duration {
        match self.srtt {
            Some(srtt) => {
                // RTO = SRTT + 4 * RTTVAR (RFC 6298)
                let rto = srtt + self.rttvar * 4;
                rto.max(self.config.initial_rto).min(self.config.max_rto)
            }
            None => self.config.initial_rto,
        }
    }

    fn update_rtt(&mut self, rtt: Duration) {
        match self.srtt {
            Some(srtt) => {
                // RTTVAR = (1 - beta) * RTTVAR + beta * |SRTT - R|
                // SRTT = (1 - alpha) * SRTT + alpha * R
                // where alpha = 1/8, beta = 1/4
                let diff = rtt.abs_diff(srtt);
                self.rttvar = Duration::from_secs_f64(
                    0.75 * self.rttvar.as_secs_f64() + 0.25 * diff.as_secs_f64(),
                );
                self.srtt = Some(Duration::from_secs_f64(
                    0.875 * srtt.as_secs_f64() + 0.125 * rtt.as_secs_f64(),
                ));
            }
            None => {
                // First RTT measurement
                self.srtt = Some(rtt);
                self.rttvar = rtt / 2;
            }
        }
    }
}

/// Reassembles fragmented TLS records
pub struct TlsRecordReassembler {
    /// Buffer for partial records
    buffer: Vec<u8>,
    /// Maximum buffer size
    max_size: usize,
}

impl TlsRecordReassembler {
    /// Create a new reassembler
    pub fn new(max_size: usize) -> Self {
        Self {
            buffer: Vec::new(),
            max_size,
        }
    }

    /// Bytes held (an incomplete record)
    pub fn buffered(&self) -> usize {
        self.buffer.len()
    }

    /// Add data to the buffer
    pub fn add(&mut self, data: &[u8]) -> Result<()> {
        if self.buffer.len() + data.len() > self.max_size {
            return Err(ProtocolError::InvalidPacket("TLS record too large".into()));
        }
        self.buffer.extend_from_slice(data);
        Ok(())
    }

    /// Try to extract complete TLS records
    pub fn extract_records(&mut self) -> Vec<Bytes> {
        let mut records = Vec::new();

        while self.buffer.len() >= 5 {
            // TLS record header: type (1) + version (2) + length (2)
            let length = u16::from_be_bytes([self.buffer[3], self.buffer[4]]) as usize;

            if self.buffer.len() < 5 + length {
                break; // Incomplete record
            }

            let record = self.buffer.drain(..5 + length).collect::<Vec<_>>();
            records.push(Bytes::from(record));
        }

        records
    }

    /// Get buffer length
    pub fn len(&self) -> usize {
        self.buffer.len()
    }

    /// Check if buffer is empty
    pub fn is_empty(&self) -> bool {
        self.buffer.is_empty()
    }

    /// Clear the buffer
    pub fn clear(&mut self) {
        self.buffer.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replayed_old_ids_cannot_grow_the_ack_queue() {
        let mut transport = ReliableTransport::new(ReliableConfig::default());
        for id in 0..80 {
            transport.receive(id, Bytes::from_static(b"x")).unwrap();
            while !transport.get_acks().is_empty() {}
        }
        for id in 0..80 {
            transport.receive(id, Bytes::from_static(b"x")).unwrap();
        }
        assert!(transport.pending_acks.len() <= ReliableTransport::MAX_PENDING_ACKS);
        // A new packet is still ACKed
        transport.receive(80, Bytes::from_static(b"x")).unwrap();
        assert!(transport.pending_acks.contains(&80));
    }

    #[test]
    fn oversized_control_payloads_are_refused_unacked() {
        let mut transport = ReliableTransport::new(ReliableConfig::default());
        let big = Bytes::from(vec![0u8; ReliableTransport::MAX_PAYLOAD + 1]);
        assert!(transport.receive(1, big).is_err());
        assert!(transport.get_acks().is_empty());
        assert!(transport.out_of_order.is_empty());
        let fits = Bytes::from(vec![0u8; ReliableTransport::MAX_PAYLOAD]);
        assert_eq!(transport.receive(0, fits).unwrap().len(), 1);
    }

    #[test]
    fn test_reliable_basic() {
        let mut transport = ReliableTransport::new(ReliableConfig::default());

        // Send a packet
        let (id, _) = transport.send(Bytes::from_static(b"hello")).unwrap();
        assert_eq!(id, 0);
        assert!(transport.has_pending());

        // ACK it
        transport.process_acks(&[0]);
        assert!(!transport.has_pending());
    }

    #[test]
    fn exhausted_retransmits_mark_failure() {
        let mut transport = ReliableTransport::new(ReliableConfig {
            initial_rto: Duration::ZERO,
            max_rto: Duration::ZERO,
            max_retransmits: 2,
            ..ReliableConfig::default()
        });
        transport.send(Bytes::from_static(b"lost")).unwrap();
        assert_eq!(transport.get_retransmits().len(), 1);
        assert_eq!(transport.get_retransmits().len(), 1);
        assert!(!transport.has_failed());
        assert!(transport.get_retransmits().is_empty());
        assert!(transport.has_failed());
    }

    #[test]
    fn far_future_packets_are_dropped_unacked() {
        let mut transport = ReliableTransport::new(ReliableConfig::default());
        let far = ReliableTransport::MAX_OUT_OF_ORDER as u32 + 1;
        assert!(transport.receive(far, Bytes::new()).unwrap().is_empty());
        assert!(transport.get_acks().is_empty());
        // ...and do not take buffer space from real reordering
        assert!(
            transport
                .receive(2, Bytes::from_static(b"b"))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            transport
                .receive(0, Bytes::from_static(b"a"))
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            transport
                .receive(1, Bytes::from_static(b"m"))
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn send_window_is_bounded_by_the_oldest_unacked_packet() {
        let mut transport = ReliableTransport::new(ReliableConfig::default());
        for _ in 0..8 {
            transport.send(Bytes::new()).unwrap();
        }
        assert!(!transport.has_send_room());
        // Packets 1..7 are ACKed but 0 is still outstanding: no room yet
        transport.process_acks(&[1, 2, 3, 4, 5, 6, 7]);
        assert!(!transport.has_send_room());
        transport.process_acks(&[0]);
        assert!(transport.has_send_room());
    }

    #[test]
    fn acks_are_deduplicated_and_capped_per_packet() {
        let mut transport = ReliableTransport::new(ReliableConfig::default());
        for id in 0..10 {
            transport.receive(id, Bytes::new()).unwrap();
        }
        transport.receive(3, Bytes::new()).unwrap(); // duplicate, still queued
        assert_eq!(transport.get_acks(), (0..8).collect::<Vec<_>>());
        assert_eq!(transport.get_acks(), vec![8, 9]);
        assert!(transport.get_acks().is_empty());
    }

    #[test]
    fn duplicates_are_acked_again() {
        let mut transport = ReliableTransport::new(ReliableConfig::default());
        transport.receive(0, Bytes::new()).unwrap();
        transport.get_acks();
        assert!(transport.receive(0, Bytes::new()).unwrap().is_empty());
        assert_eq!(transport.get_acks(), vec![0]);
    }

    #[test]
    fn test_reliable_receive() {
        let mut transport = ReliableTransport::new(ReliableConfig::default());

        // Receive packet 0
        let data = transport.receive(0, Bytes::from_static(b"first")).unwrap();
        assert_eq!(data, vec![Bytes::from_static(b"first")]);

        // Receive packets 3 and 2 (out of order)
        assert!(
            transport
                .receive(3, Bytes::from_static(b"fourth"))
                .unwrap()
                .is_empty()
        );
        assert!(
            transport
                .receive(2, Bytes::from_static(b"third"))
                .unwrap()
                .is_empty()
        );

        // Packet 1 fills the gap: 1, 2 and 3 are delivered in order
        let data = transport.receive(1, Bytes::from_static(b"second")).unwrap();
        assert_eq!(
            data,
            vec![
                Bytes::from_static(b"second"),
                Bytes::from_static(b"third"),
                Bytes::from_static(b"fourth"),
            ]
        );

        // Duplicates deliver nothing
        assert!(
            transport
                .receive(2, Bytes::from_static(b"third"))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn test_tls_reassembler() {
        let mut reassembler = TlsRecordReassembler::new(16384);

        // Add partial TLS record header
        reassembler.add(&[0x17, 0x03, 0x03, 0x00, 0x05]).unwrap();
        assert!(reassembler.extract_records().is_empty());

        // Add the rest
        reassembler.add(&[1, 2, 3, 4, 5]).unwrap();
        let records = reassembler.extract_records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].len(), 10); // 5 header + 5 payload
    }
}

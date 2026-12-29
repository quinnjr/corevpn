//! Symmetric cipher implementations for data channel encryption
//!
//! Supports ChaCha20-Poly1305 (preferred) and AES-256-GCM (fallback).
//! Both provide authenticated encryption with associated data (AEAD).
//!
//! # Performance Optimizations
//! - Cipher instances are cached in PacketCipher
//! - Counter-based nonces avoid RNG syscalls
//! - Pre-allocated output buffers reduce allocations
//! - Inlined hot paths for better performance

use aes_gcm::{Aes256Gcm, KeyInit};
use chacha20poly1305::{
    ChaCha20Poly1305,
    aead::{Generate, Nonce},
};
use serde::{Deserialize, Serialize};
use zeroize::ZeroizeOnDrop;

use crate::{CryptoError, Result};

/// Supported cipher suites
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CipherSuite {
    /// ChaCha20-Poly1305 - preferred for software implementations
    #[default]
    ChaCha20Poly1305,
    /// AES-256-GCM - hardware accelerated on modern CPUs
    Aes256Gcm,
}

impl CipherSuite {
    /// Key size in bytes (256 bits for both suites)
    pub const KEY_SIZE: usize = 32;
    /// Nonce size in bytes (96 bits for both suites)
    pub const NONCE_SIZE: usize = 12;
    /// Authentication tag size in bytes (128 bits for both suites)
    pub const TAG_SIZE: usize = 16;

    /// Get the key size for this cipher suite
    #[inline(always)]
    pub const fn key_size(&self) -> usize {
        Self::KEY_SIZE
    }

    /// Get the nonce size for this cipher suite
    #[inline(always)]
    pub const fn nonce_size(&self) -> usize {
        Self::NONCE_SIZE
    }

    /// Get the tag size for this cipher suite
    #[inline(always)]
    pub const fn tag_size(&self) -> usize {
        Self::TAG_SIZE
    }
}

/// Data channel encryption key with secure memory handling
pub struct DataChannelKey {
    key: [u8; 32],
    /// Implicit IV for AEAD nonce construction (12 bytes from hmac key; bytes 4..12 used as nonce tail)
    implicit_iv: [u8; 12],
    cipher_suite: CipherSuite,
}

impl DataChannelKey {
    /// Create a new data channel key (with zero implicit IV for non-AEAD or tests)
    pub fn new(key: [u8; 32], cipher_suite: CipherSuite) -> Self {
        Self {
            key,
            implicit_iv: [0u8; 12],
            cipher_suite,
        }
    }

    /// Create a new data channel key with implicit IV (for OpenVPN AEAD)
    pub fn new_with_iv(key: [u8; 32], implicit_iv: [u8; 12], cipher_suite: CipherSuite) -> Self {
        Self {
            key,
            implicit_iv,
            cipher_suite,
        }
    }

    /// Get the cipher suite
    pub fn cipher_suite(&self) -> CipherSuite {
        self.cipher_suite
    }

    /// Get the raw key bytes (for debug logging)
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// Get the implicit IV
    pub fn implicit_iv(&self) -> &[u8; 12] {
        &self.implicit_iv
    }

    /// Create a cipher instance
    pub fn cipher(&self) -> Cipher {
        Cipher::new(&self.key, self.cipher_suite)
    }
}

impl Drop for DataChannelKey {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.key.zeroize();
        self.implicit_iv.zeroize();
    }
}

impl ZeroizeOnDrop for DataChannelKey {}

/// AEAD cipher for encrypting/decrypting data channel packets
pub struct Cipher {
    inner: CipherInner,
    suite: CipherSuite,
}

enum CipherInner {
    ChaCha(ChaCha20Poly1305),
    Aes(Box<Aes256Gcm>),
}

impl Cipher {
    /// Create a new cipher instance
    #[inline]
    pub fn new(key: &[u8; 32], suite: CipherSuite) -> Self {
        let inner = match suite {
            CipherSuite::ChaCha20Poly1305 => CipherInner::ChaCha(ChaCha20Poly1305::new(key.into())),
            CipherSuite::Aes256Gcm => CipherInner::Aes(Box::new(Aes256Gcm::new(key.into()))),
        };
        Self { inner, suite }
    }

    /// Encrypt plaintext with associated data
    ///
    /// Returns ciphertext with authentication tag appended.
    #[inline]
    pub fn encrypt(&self, nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        use aes_gcm::aead::Payload;
        use chacha20poly1305::aead::Aead;

        let payload = Payload {
            msg: plaintext,
            aad,
        };

        match &self.inner {
            CipherInner::ChaCha(cipher) => cipher
                .encrypt(nonce.into(), payload)
                .map_err(|_| CryptoError::EncryptionFailed("ChaCha20-Poly1305 encryption failed")),
            CipherInner::Aes(cipher) => cipher
                .encrypt(nonce.into(), payload)
                .map_err(|_| CryptoError::EncryptionFailed("AES-256-GCM encryption failed")),
        }
    }

    /// Encrypt plaintext into pre-allocated buffer
    ///
    /// Returns the number of bytes written.
    /// Buffer must have capacity for plaintext + TAG_SIZE bytes.
    #[inline]
    pub fn encrypt_into(
        &self,
        nonce: &[u8; 12],
        plaintext: &[u8],
        aad: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<usize> {
        use aes_gcm::aead::Payload;
        use chacha20poly1305::aead::Aead;

        let payload = Payload {
            msg: plaintext,
            aad,
        };
        let start_len = out.len();

        let ciphertext = match &self.inner {
            CipherInner::ChaCha(cipher) => cipher.encrypt(nonce.into(), payload).map_err(|_| {
                CryptoError::EncryptionFailed("ChaCha20-Poly1305 encryption failed")
            })?,
            CipherInner::Aes(cipher) => cipher
                .encrypt(nonce.into(), payload)
                .map_err(|_| CryptoError::EncryptionFailed("AES-256-GCM encryption failed"))?,
        };

        out.extend_from_slice(&ciphertext);
        Ok(out.len() - start_len)
    }

    /// Decrypt ciphertext with associated data
    ///
    /// Verifies authentication tag and returns plaintext.
    #[inline]
    pub fn decrypt(&self, nonce: &[u8; 12], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        use aes_gcm::aead::Payload;
        use chacha20poly1305::aead::Aead;

        let payload = Payload {
            msg: ciphertext,
            aad,
        };

        match &self.inner {
            CipherInner::ChaCha(cipher) => cipher
                .decrypt(nonce.into(), payload)
                .map_err(|_| CryptoError::DecryptionFailed),
            CipherInner::Aes(cipher) => cipher
                .decrypt(nonce.into(), payload)
                .map_err(|_| CryptoError::DecryptionFailed),
        }
    }

    /// Generate a random nonce from the operating system's RNG
    ///
    /// Note: For high-throughput scenarios, consider using counter-based nonces
    /// via PacketCipher which avoids syscall overhead.
    #[inline]
    pub fn generate_nonce(&self) -> [u8; 12] {
        match &self.inner {
            CipherInner::ChaCha(_) => Nonce::<ChaCha20Poly1305>::generate().into(),
            CipherInner::Aes(_) => Nonce::<Aes256Gcm>::generate().into(),
        }
    }

    /// Get the cipher suite
    #[inline(always)]
    pub fn suite(&self) -> CipherSuite {
        self.suite
    }
}

/// Packet encryptor with automatic nonce management and replay protection.
///
/// Implements the OpenVPN AEAD data channel format:
/// - 4-byte packet ID (big-endian counter)
/// - Nonce = `[packet_id_be(4)] || [implicit_iv[4..12]]`
/// - On-wire: `[packet_id(4)] [AEAD_tag(16)] [ciphertext]`
/// - AAD = packet_id bytes (4 bytes)
///
/// # Performance
/// - Uses counter-based nonces (no RNG syscalls)
/// - Caches cipher instance for reuse
/// - Pre-allocates output buffers with known capacity
pub struct PacketCipher {
    cipher: Cipher,
    /// Implicit IV from key derivation (first 8 bytes used as nonce tail)
    implicit_iv: [u8; 12],
    /// Outgoing packet counter (32-bit, matching OpenVPN packet_id_type)
    tx_counter: u32,
    /// Replay protection window
    rx_window: ReplayWindow,
}

/// Packet ID header size (4-byte counter, matching OpenVPN)
const PACKET_ID_SIZE: usize = 4;

impl PacketCipher {
    /// Create a new packet cipher
    #[inline]
    pub fn new(key: DataChannelKey) -> Self {
        let implicit_iv = *key.implicit_iv();
        Self {
            cipher: key.cipher(),
            implicit_iv,
            tx_counter: 0,
            rx_window: ReplayWindow::new(),
        }
    }

    /// Build a 12-byte AEAD nonce from implicit IV and packet ID.
    ///
    /// OpenVPN AEAD nonce construction (see openvpn_encrypt_aead in crypto.c):
    ///
    /// 1. Start with iv[0..12] = [packet_id_be(4), 0, 0, 0, 0, 0, 0, 0, 0]
    /// 2. XOR the entire 12-byte iv with implicit_iv[0..12]:
    ///    for i in 0..12: iv[i] ^= implicit_iv[i]
    ///
    /// Result: nonce[0..4] = packet_id XOR implicit_iv[0..4]
    ///         nonce[4..12] = implicit_iv[4..12]
    #[inline(always)]
    fn build_nonce(&self, pid_bytes: &[u8; 4]) -> [u8; 12] {
        let mut nonce = self.implicit_iv;
        nonce[0] ^= pid_bytes[0];
        nonce[1] ^= pid_bytes[1];
        nonce[2] ^= pid_bytes[2];
        nonce[3] ^= pid_bytes[3];
        nonce
    }

    /// Encrypt a packet (OpenVPN AEAD tag-before-ciphertext format).
    ///
    /// `ad_prefix` is the header bytes (opcode + peer_id for V2) that precede
    /// the packet ID in the on-wire format. OpenVPN authenticates these as part
    /// of the AEAD AAD: `AAD = [ad_prefix] [packet_id(4)]`.
    ///
    /// Returns: `[packet_id(4)] [AEAD_tag(16)] [ciphertext]`
    ///
    /// OpenVPN non-epoch AEAD format places the tag before the ciphertext:
    /// `[packet_id(4)] [tag(16)] [ciphertext]`
    /// The AEAD library produces ciphertext||tag, so we reorder to tag||ciphertext.
    #[inline]
    pub fn encrypt(&mut self, plaintext: &[u8], ad_prefix: &[u8]) -> Result<Vec<u8>> {
        self.tx_counter = self
            .tx_counter
            .checked_add(1)
            .ok_or(CryptoError::EncryptionFailed("packet counter overflow"))?;

        let pid_bytes = self.tx_counter.to_be_bytes();
        let nonce = self.build_nonce(&pid_bytes);

        // Build full AAD: [ad_prefix] [pid(4)]
        let mut aad = Vec::with_capacity(ad_prefix.len() + PACKET_ID_SIZE);
        aad.extend_from_slice(ad_prefix);
        aad.extend_from_slice(&pid_bytes);

        // AEAD encrypt: produces ciphertext || tag (standard AEAD output)
        let ct_tag = self.cipher.encrypt(&nonce, plaintext, &aad)?;

        // Reorder to tag-before-ciphertext format for OpenVPN compatibility:
        // AEAD output: [ciphertext(N)] [tag(16)]
        // Wire format: [pid(4)] [tag(16)] [ciphertext(N)]
        let ct_len = ct_tag.len() - CipherSuite::TAG_SIZE;
        let ciphertext = &ct_tag[..ct_len];
        let tag = &ct_tag[ct_len..];

        let mut output = Vec::with_capacity(PACKET_ID_SIZE + ct_tag.len());
        output.extend_from_slice(&pid_bytes);
        output.extend_from_slice(tag);
        output.extend_from_slice(ciphertext);

        Ok(output)
    }

    /// Encrypt a packet into a pre-allocated buffer
    ///
    /// Returns the total bytes written.
    /// Buffer should be cleared before calling.
    #[inline]
    pub fn encrypt_into(
        &mut self,
        plaintext: &[u8],
        ad_prefix: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<usize> {
        self.tx_counter = self
            .tx_counter
            .checked_add(1)
            .ok_or(CryptoError::EncryptionFailed("packet counter overflow"))?;

        let pid_bytes = self.tx_counter.to_be_bytes();
        let nonce = self.build_nonce(&pid_bytes);

        // Build full AAD: [ad_prefix] [pid(4)]
        let mut aad = Vec::with_capacity(ad_prefix.len() + PACKET_ID_SIZE);
        aad.extend_from_slice(ad_prefix);
        aad.extend_from_slice(&pid_bytes);

        let ct_tag = self.cipher.encrypt(&nonce, plaintext, &aad)?;

        // Reorder to tag-before-ciphertext format
        let ct_len = ct_tag.len() - CipherSuite::TAG_SIZE;
        let ciphertext = &ct_tag[..ct_len];
        let tag = &ct_tag[ct_len..];

        let total = PACKET_ID_SIZE + ct_tag.len();
        output.extend_from_slice(&pid_bytes);
        output.extend_from_slice(tag);
        output.extend_from_slice(ciphertext);

        Ok(total)
    }

    /// Decrypt a packet with replay protection (OpenVPN AEAD format).
    ///
    /// `ad_prefix` is the header bytes (opcode + peer_id for V2) that precede
    /// the packet ID in the on-wire format. OpenVPN authenticates these as part
    /// of the AEAD AAD: `AAD = [ad_prefix] [packet_id(4)]`.
    ///
    /// Supports both tag-at-end and tag-before-ciphertext formats:
    /// - Tag-at-end (OpenVPN 2.6+): `[pid(4)] [ciphertext] [tag(16)]`
    /// - Tag-before (legacy):       `[pid(4)] [tag(16)] [ciphertext]`
    ///
    /// Tries tag-at-end first, falls back to tag-before if decryption fails.
    #[inline]
    pub fn decrypt(&mut self, packet: &[u8], ad_prefix: &[u8]) -> Result<Vec<u8>> {
        const MIN_PACKET_SIZE: usize = PACKET_ID_SIZE + CipherSuite::TAG_SIZE;

        if packet.len() < MIN_PACKET_SIZE {
            return Err(CryptoError::DecryptionFailed);
        }

        // Extract 4-byte packet ID
        let pid_bytes: [u8; 4] = packet[..4].try_into().unwrap();
        let counter = u32::from_be_bytes(pid_bytes) as u64;

        // Check replay; the window only moves once the packet authenticates
        // (below), so a forged packet with a high ID cannot make the peer's
        // real packets look like replays
        if !self.rx_window.check(counter) {
            return Err(CryptoError::ReplayDetected);
        }

        let nonce = self.build_nonce(&pid_bytes);

        // Build full AAD: [ad_prefix] [pid(4)]
        let mut aad = Vec::with_capacity(ad_prefix.len() + PACKET_ID_SIZE);
        aad.extend_from_slice(ad_prefix);
        aad.extend_from_slice(&pid_bytes);

        // For tag-before (OpenVPN non-epoch): [pid(4)] [tag(16)] [ciphertext]
        let tag = &packet[PACKET_ID_SIZE..PACKET_ID_SIZE + CipherSuite::TAG_SIZE];
        let ct = &packet[PACKET_ID_SIZE + CipherSuite::TAG_SIZE..];
        let mut ct_tag_reordered = Vec::with_capacity(ct.len() + CipherSuite::TAG_SIZE);
        ct_tag_reordered.extend_from_slice(ct);
        ct_tag_reordered.extend_from_slice(tag);

        // For tag-at-end (epoch format): [pid(4)] [ciphertext] [tag(16)]
        let ct_tag_end = &packet[PACKET_ID_SIZE..];

        // Try tag-at-end first (OpenVPN 2.6+ default), then tag-before (legacy)
        let plaintext = match self.cipher.decrypt(&nonce, ct_tag_end, &aad) {
            Ok(plaintext) => plaintext,
            Err(_) => self.cipher.decrypt(&nonce, &ct_tag_reordered, &aad)?,
        };
        self.rx_window.check_and_update(counter);
        Ok(plaintext)
    }

    /// Get current TX counter (for debugging/stats)
    #[inline(always)]
    pub fn tx_counter(&self) -> u64 {
        self.tx_counter as u64
    }
}

/// Sliding window for replay protection
///
/// Uses a 128-bit bitmap for efficient replay detection with O(1) operations.
/// The window tracks the last 128 packet IDs relative to the highest seen.
struct ReplayWindow {
    /// Highest seen packet ID
    highest: u64,
    /// Bitmap of recently seen packets (relative to highest)
    /// Bit 0 = highest, bit N = highest - N
    bitmap: u128,
}

impl ReplayWindow {
    /// Window size in packets (128 bits = 128 packet tracking)
    const WINDOW_SIZE: u64 = 128;

    #[inline]
    fn new() -> Self {
        Self {
            highest: 0,
            bitmap: 0,
        }
    }

    /// Whether `packet_id` is new (not a replay, not too old), without
    /// recording it
    #[inline]
    fn check(&self, packet_id: u64) -> bool {
        if packet_id == 0 {
            return false;
        }
        if packet_id > self.highest {
            return true;
        }
        let diff = self.highest - packet_id;
        diff < Self::WINDOW_SIZE && self.bitmap & (1u128 << diff) == 0
    }

    /// Check if packet ID is valid (not replayed) and update window
    ///
    /// Returns true if the packet should be processed, false if it's a replay
    /// or too old.
    #[inline]
    fn check_and_update(&mut self, packet_id: u64) -> bool {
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
                // Use saturating shift to handle edge cases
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
            let mask = 1u128 << diff;
            if self.bitmap & mask != 0 {
                return false; // Replay detected
            }

            // Mark as seen
            self.bitmap |= mask;
            true
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt() {
        let key = [0x42u8; 32];

        for suite in [CipherSuite::ChaCha20Poly1305, CipherSuite::Aes256Gcm] {
            let cipher = Cipher::new(&key, suite);
            let nonce = cipher.generate_nonce();
            let plaintext = b"Hello, CoreVPN!";
            let aad = b"associated data";

            let ciphertext = cipher.encrypt(&nonce, plaintext, aad).unwrap();
            let decrypted = cipher.decrypt(&nonce, &ciphertext, aad).unwrap();

            assert_eq!(plaintext.as_slice(), decrypted.as_slice());
        }
    }

    fn hex(digits: &str) -> Vec<u8> {
        digits
            .as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    /// A published test vector: what `suite` must encrypt to, byte for byte,
    /// and decrypt from
    struct KnownAnswer<'a> {
        suite: CipherSuite,
        key: &'a str,
        nonce: &'a str,
        aad: &'a str,
        plaintext: &'a [u8],
        ciphertext: &'a str,
        tag: &'a str,
    }

    impl KnownAnswer<'_> {
        fn check(&self) {
            let cipher = Cipher::new(&hex(self.key).try_into().unwrap(), self.suite);
            let nonce: [u8; 12] = hex(self.nonce).try_into().unwrap();
            let aad = hex(self.aad);
            let mut sealed = hex(self.ciphertext);
            sealed.extend_from_slice(&hex(self.tag));

            let encrypted = cipher.encrypt(&nonce, self.plaintext, &aad).unwrap();
            assert_eq!(encrypted, sealed);
            let mut out = vec![0xee];
            let written = cipher
                .encrypt_into(&nonce, self.plaintext, &aad, &mut out)
                .unwrap();
            assert_eq!(written, sealed.len());
            assert_eq!(out[1..], sealed);
            assert_eq!(
                cipher.decrypt(&nonce, &sealed, &aad).unwrap(),
                self.plaintext
            );

            // One bit off anywhere, tag and associated data included, is refused
            for i in 0..sealed.len() {
                let mut tampered = sealed.clone();
                tampered[i] ^= 1;
                assert!(cipher.decrypt(&nonce, &tampered, &aad).is_err(), "{i}");
            }
            let mut other_aad = aad.clone();
            other_aad[0] ^= 1;
            assert!(cipher.decrypt(&nonce, &sealed, &other_aad).is_err());
        }
    }

    #[test]
    fn chacha20_poly1305_matches_rfc_8439() {
        // RFC 8439, section 2.8.2
        KnownAnswer {
            suite: CipherSuite::ChaCha20Poly1305,
            key: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
            nonce: "070000004041424344454647",
            aad: "50515253c0c1c2c3c4c5c6c7",
            plaintext: b"Ladies and Gentlemen of the class of '99: If I could offer you \
                         only one tip for the future, sunscreen would be it.",
            ciphertext: "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
                         3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
                         92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
                         3ff4def08e4b7a9de576d26586cec64b6116",
            tag: "1ae10b594f09e26a7e902ecbd0600691",
        }
        .check();
    }

    #[test]
    fn aes_256_gcm_matches_the_gcm_specification() {
        // "The Galois/Counter Mode of Operation (GCM)", McGrew and Viega, as
        // submitted to NIST: appendix B, test case 16
        KnownAnswer {
            suite: CipherSuite::Aes256Gcm,
            key: "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            nonce: "cafebabefacedbaddecaf888",
            aad: "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            plaintext: &hex(
                "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
                 1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            ),
            ciphertext: "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
                         8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
            tag: "76fc6ece0f4e1768cddf8853bb2d551b",
        }
        .check();
    }

    #[test]
    fn data_packets_keep_their_wire_format() {
        // Computed with OpenSSL's AEADs: the nonce is the packet ID XORed into
        // the implicit IV, the associated data the V2 header and the packet
        // ID, and a packet `[packet_id(4)] [tag(16)] [ciphertext]`
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let iv: [u8; 12] = std::array::from_fn(|i| 0xa0 + i as u8);
        let ad = [0x48, 0x00, 0x00, 0x01];
        let plaintexts: [&[u8]; 2] = [b"CoreVPN data channel", b""];
        for (suite, packets) in [
            (
                CipherSuite::ChaCha20Poly1305,
                [
                    "00000001a893aa12c09cb2840d5d6f378b349e4f\
                     65dc14e0f8d5bb24657229b2ef5de9770548447b",
                    "000000023d31bc0367b56ace927bf4cd3d7f10bf",
                ],
            ),
            (
                CipherSuite::Aes256Gcm,
                [
                    "0000000112c772fc55cbfae302a8cf9332fc9ac2\
                     8c18aae7f50670b764a0bf41e736cb5caa55603e",
                    "00000002b19e01f10c1d5ad0ccc5acf6e21e35ef",
                ],
            ),
        ] {
            let new = || PacketCipher::new(DataChannelKey::new_with_iv(key, iv, suite));
            let (mut encryptor, mut into_encryptor, mut decryptor) = (new(), new(), new());
            for (plaintext, packet) in plaintexts.into_iter().zip(packets) {
                let packet = hex(packet);
                assert_eq!(encryptor.encrypt(plaintext, &ad).unwrap(), packet);
                let mut out = Vec::new();
                into_encryptor
                    .encrypt_into(plaintext, &ad, &mut out)
                    .unwrap();
                assert_eq!(out, packet);
                assert_eq!(decryptor.decrypt(&packet, &ad).unwrap(), plaintext);
            }
        }
    }

    #[test]
    fn test_authentication_failure() {
        let key = [0x42u8; 32];
        let cipher = Cipher::new(&key, CipherSuite::ChaCha20Poly1305);
        let nonce = cipher.generate_nonce();

        let ciphertext = cipher.encrypt(&nonce, b"test", b"aad").unwrap();

        // Tamper with ciphertext
        let mut tampered = ciphertext.clone();
        tampered[0] ^= 0xFF;

        assert!(cipher.decrypt(&nonce, &tampered, b"aad").is_err());
    }

    #[test]
    fn test_packet_cipher_replay_protection() {
        let iv = [0xABu8; 12];
        let key = DataChannelKey::new_with_iv([0x42u8; 32], iv, CipherSuite::ChaCha20Poly1305);
        let mut encryptor = PacketCipher::new(key);

        let key2 = DataChannelKey::new_with_iv([0x42u8; 32], iv, CipherSuite::ChaCha20Poly1305);
        let mut decryptor = PacketCipher::new(key2);

        let ad = &[0x48u8, 0x00, 0x00, 0x01]; // V2 header: opcode + peer_id

        // Encrypt some packets
        let p1 = encryptor.encrypt(b"packet 1", ad).unwrap();
        let p2 = encryptor.encrypt(b"packet 2", ad).unwrap();
        let p3 = encryptor.encrypt(b"packet 3", ad).unwrap();

        // Decrypt in order - should work
        assert!(decryptor.decrypt(&p1, ad).is_ok());
        assert!(decryptor.decrypt(&p2, ad).is_ok());

        // Replay p1 - should fail
        assert!(decryptor.decrypt(&p1, ad).is_err());

        // p3 out of order - should work
        assert!(decryptor.decrypt(&p3, ad).is_ok());

        // Replay p3 - should fail
        assert!(decryptor.decrypt(&p3, ad).is_err());
    }

    #[test]
    fn forged_packets_do_not_move_the_replay_window() {
        let iv = [0x24u8; 12];
        let key = DataChannelKey::new_with_iv([0x42u8; 32], iv, CipherSuite::ChaCha20Poly1305);
        let mut encryptor = PacketCipher::new(key);
        let key2 = DataChannelKey::new_with_iv([0x42u8; 32], iv, CipherSuite::ChaCha20Poly1305);
        let mut decryptor = PacketCipher::new(key2);
        let genuine = encryptor.encrypt(b"real", &[]).unwrap();

        // A forged packet with a far-ahead ID fails authentication...
        let mut forged = vec![0xff, 0xff, 0xff, 0x00];
        forged.extend_from_slice(&[0u8; 32]);
        assert!(decryptor.decrypt(&forged, &[]).is_err());
        // ...and the genuine packet with a low ID is still accepted
        assert_eq!(decryptor.decrypt(&genuine, &[]).unwrap(), b"real");
        assert!(decryptor.decrypt(&genuine, &[]).is_err(), "replay");
    }

    #[test]
    fn test_replay_window() {
        let mut window = ReplayWindow::new();

        assert!(window.check_and_update(1));
        assert!(window.check_and_update(2));
        assert!(!window.check_and_update(1)); // Replay
        assert!(window.check_and_update(100));
        assert!(!window.check_and_update(1)); // Too old
        assert!(window.check_and_update(99)); // In window
        assert!(!window.check_and_update(99)); // Replay
    }
}

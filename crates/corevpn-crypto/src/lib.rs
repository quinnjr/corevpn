//! CoreVPN Cryptographic Primitives
//!
//! This crate provides the cryptographic foundation for CoreVPN. Symmetric
//! primitives are pure Rust; ML-DSA comes from AWS-LC via `aws-lc-rs`.
//! No OpenSSL dependency. See [`pq`] for the post-quantum policy.
//!
//! # Security Principles
//! - All key material implements `Zeroize` for secure memory clearing
//! - Constant-time comparisons for all authentication operations
//! - No custom cryptography - only well-audited implementations
//! - Perfect Forward Secrecy through ephemeral key exchange

#![forbid(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]

pub mod cert;
pub mod cipher;
pub mod error;
pub mod hmac_auth;
pub mod kdf;
pub mod keys;
pub mod pq;

pub use cert::{
    Certificate, CertificateAuthority, CertificateIdentity, CertificateRequest,
    client_trust_anchors, parse_static_key,
};
pub use cipher::{Cipher, CipherSuite, DataChannelKey, PacketCipher};
pub use error::{CryptoError, Result};
pub use hmac_auth::HmacAuth;
pub use kdf::{KeyMaterial, derive_keys, openvpn_prf};
pub use keys::{
    KeyPair, PublicKey, SharedSecret, Signature, SigningKey, StaticSecret, VerifyingKey,
};
pub use pq::{ACCEPTED_SIGNATURE_ALGORITHMS, ISSUANCE_ALGORITHM};

/// Fill `buf` from the OS random number generator
///
/// # Panics
///
/// If the OS cannot provide random bytes.
pub(crate) fn fill_os_random(buf: &mut [u8]) {
    rand::TryRng::try_fill_bytes(&mut rand::rngs::SysRng, buf)
        .expect("the OS random number generator failed");
}

/// Securely generate random bytes
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    fill_os_random(&mut buf);
    buf
}

/// Generate a cryptographically secure session ID
pub fn generate_session_id() -> [u8; 8] {
    random_bytes()
}

/// Generate a cryptographically secure packet ID
pub fn generate_packet_id() -> u32 {
    u32::from_be_bytes(random_bytes())
}

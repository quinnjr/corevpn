# corevpn-crypto

[![Crates.io](https://img.shields.io/crates/v/corevpn-crypto.svg)](https://crates.io/crates/corevpn-crypto)
[![Documentation](https://docs.rs/corevpn-crypto/badge.svg)](https://docs.rs/corevpn-crypto)
[![License](https://img.shields.io/crates/l/corevpn-crypto.svg)](https://github.com/quinnjr/corevpn)

Cryptographic primitives for CoreVPN - secure key exchange, encryption, and certificate handling.

## Features

- **Post-Quantum PKI**: ML-DSA-65 (FIPS 204) certificate authority, server and client certificates
- **Post-Quantum Policy**: the accepted signature algorithms (ML-DSA, plus Ed25519 during migration)
- **Encryption**: ChaCha20-Poly1305 and AES-256-GCM AEAD ciphers
- **Certificates**: X.509 generation and chain validation (signatures verified with webpki)
- **Key Derivation**: HKDF-based key derivation
- **HMAC Authentication**: OpenVPN-compatible tls-auth
- **Secure Memory**: Zeroization of sensitive data

## Usage

```rust
use corevpn_crypto::CertificateAuthority;

// Generate an ML-DSA-65 Certificate Authority (10 years)
let ca = CertificateAuthority::new("My VPN CA", "My Org", 3650)?;

// Issue ML-DSA-65 server and client certificates
let server = ca.issue_server_certificate("vpn.example.com", &["vpn.example.com".into()], &[], 365)?;
// Issue client certificates in the name's current revocation generation
// (from corevpn-config's RevocationList::current_generation), so a client
// reissued after being revoked gets a valid certificate
let generation = 0; // list.current_generation("alice")
let client = ca.issue_client_certificate_for_generation("alice", Some("alice@example.com"), 90, generation)?;

// Verify the chain signature and validity period
client.validate()?;
```

## Security

This crate uses well-reviewed cryptographic implementations:

- `aws-lc-rs` (AWS-LC) for ML-DSA; `rcgen` and `rustls-webpki` for certificates
- `x25519-dalek` / `ed25519-dalek` for Curve25519 operations
- `chacha20poly1305` / `aes-gcm` for AEAD encryption
- `ring` for additional cryptographic primitives
- `zeroize` for secure memory handling

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](../../LICENSE-APACHE))
- MIT license ([LICENSE-MIT](../../LICENSE-MIT))

at your option.

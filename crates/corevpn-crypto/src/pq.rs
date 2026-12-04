//! Post-quantum policy and ML-DSA key handling
//!
//! CoreVPN issues ML-DSA (FIPS 204) certificates and accepts only ML-DSA
//! signatures in TLS, plus Ed25519 for certificates issued before the
//! post-quantum migration. Remove Ed25519 from [`ACCEPTED_SIGNATURE_ALGORITHMS`]
//! once every deployed certificate has been reissued.

use aws_lc_rs::signature::{
    KeyPair as _, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair,
    PqdsaSigningAlgorithm,
};
use rcgen::{PublicKeyData, SignatureAlgorithm, SigningKey};
use rustls_pki_types::SignatureVerificationAlgorithm;
use zeroize::Zeroizing;

use crate::{CryptoError, Result};

/// Algorithm used for every newly generated key (CA, server and client)
pub static ISSUANCE_ALGORITHM: &SignatureAlgorithm = &rcgen::PKCS_ML_DSA_65;

/// Certificate signature algorithms accepted when verifying a chain or a
/// TLS 1.3 `CertificateVerify`: ML-DSA, plus Ed25519 during migration.
pub static ACCEPTED_SIGNATURE_ALGORITHMS: &[&dyn SignatureVerificationAlgorithm] = &[
    webpki::aws_lc_rs::ML_DSA_65,
    webpki::aws_lc_rs::ML_DSA_87,
    webpki::aws_lc_rs::ML_DSA_44,
    webpki::aws_lc_rs::ED25519,
];

const ML_DSA_VARIANTS: [(&PqdsaSigningAlgorithm, &SignatureAlgorithm); 3] = [
    (&ML_DSA_65_SIGNING, &rcgen::PKCS_ML_DSA_65),
    (&ML_DSA_87_SIGNING, &rcgen::PKCS_ML_DSA_87),
    (&ML_DSA_44_SIGNING, &rcgen::PKCS_ML_DSA_44),
];

/// An ML-DSA private key loaded from PKCS#8.
///
/// rcgen can generate ML-DSA keys but cannot load them back
/// (<https://github.com/rustls/rcgen/issues/466>), so a CA key read from
/// disk is wrapped here and handed to rcgen as a [`SigningKey`].
pub struct MlDsaSigningKey {
    key_pair: PqdsaKeyPair,
    algorithm: &'static SignatureAlgorithm,
    pkcs8: Zeroizing<Vec<u8>>,
}

impl MlDsaSigningKey {
    /// Parse a PKCS#8 DER ML-DSA private key of any parameter set
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        for (signing, algorithm) in ML_DSA_VARIANTS {
            if let Ok(key_pair) = PqdsaKeyPair::from_pkcs8(signing, der) {
                return Ok(Self {
                    key_pair,
                    algorithm,
                    pkcs8: Zeroizing::new(der.to_vec()),
                });
            }
        }
        Err(CryptoError::InvalidPem(
            "not an ML-DSA PKCS#8 private key".into(),
        ))
    }

    /// The private key as a PKCS#8 PEM block
    pub fn serialize_pem(&self) -> String {
        pem::encode(&pem::Pem::new("PRIVATE KEY", self.pkcs8.to_vec()))
    }
}

impl PublicKeyData for MlDsaSigningKey {
    fn der_bytes(&self) -> &[u8] {
        self.key_pair.public_key().as_ref()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.algorithm
    }
}

impl SigningKey for MlDsaSigningKey {
    fn sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        let mut signature = vec![0; self.key_pair.algorithm().signature_len()];
        let len = self
            .key_pair
            .sign(msg, &mut signature)
            .map_err(|_| rcgen::Error::RemoteKeyError)?;
        signature.truncate(len);
        Ok(signature)
    }
}

/// A CA signing key: ML-DSA, or a classical key from a pre-migration CA
pub enum CaSigningKey {
    /// ML-DSA key loaded from disk
    MlDsa(MlDsaSigningKey),
    /// Key generated in this process, or a classical (Ed25519) key from disk
    Rcgen(rcgen::KeyPair),
}

impl CaSigningKey {
    /// Parse a PEM private key, trying ML-DSA first
    pub fn from_pem(key_pem: &str) -> Result<Self> {
        let block = pem::parse(key_pem).map_err(|e| CryptoError::InvalidPem(e.to_string()))?;
        if block.tag() == "PRIVATE KEY" {
            if let Ok(key) = MlDsaSigningKey::from_pkcs8_der(block.contents()) {
                return Ok(Self::MlDsa(key));
            }
        }
        rcgen::KeyPair::from_pem(key_pem)
            .map(Self::Rcgen)
            .map_err(|e| CryptoError::InvalidPem(e.to_string()))
    }

    /// The private key as a PEM block
    pub fn serialize_pem(&self) -> String {
        match self {
            Self::MlDsa(key) => key.serialize_pem(),
            Self::Rcgen(key) => key.serialize_pem(),
        }
    }

    /// Whether this is a post-quantum (ML-DSA) key
    pub fn is_post_quantum(&self) -> bool {
        let alg = self.algorithm();
        ML_DSA_VARIANTS
            .iter()
            .any(|(_, candidate)| *candidate == alg)
    }
}

impl PublicKeyData for CaSigningKey {
    fn der_bytes(&self) -> &[u8] {
        match self {
            Self::MlDsa(key) => key.der_bytes(),
            Self::Rcgen(key) => key.der_bytes(),
        }
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        match self {
            Self::MlDsa(key) => key.algorithm(),
            Self::Rcgen(key) => PublicKeyData::algorithm(key),
        }
    }
}

impl SigningKey for CaSigningKey {
    fn sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        match self {
            Self::MlDsa(key) => key.sign(msg),
            Self::Rcgen(key) => key.sign(msg),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_dsa_key_roundtrips_through_pem() {
        let generated = rcgen::KeyPair::generate_for(ISSUANCE_ALGORITHM).unwrap();
        let pem = generated.serialize_pem();

        let loaded = CaSigningKey::from_pem(&pem).unwrap();
        assert!(matches!(loaded, CaSigningKey::MlDsa(_)));
        assert!(loaded.is_post_quantum());
        assert_eq!(loaded.der_bytes(), generated.der_bytes());

        let signature = loaded.sign(b"message").unwrap();
        assert_eq!(signature.len(), ML_DSA_65_SIGNING.signature_len());
    }

    #[test]
    fn ed25519_key_loads_as_classical() {
        let generated = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let loaded = CaSigningKey::from_pem(&generated.serialize_pem()).unwrap();
        assert!(matches!(loaded, CaSigningKey::Rcgen(_)));
        assert!(!loaded.is_post_quantum());
    }
}

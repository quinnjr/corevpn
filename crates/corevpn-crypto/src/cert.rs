//! X.509 Certificate generation and management
//!
//! Generates certificates compatible with OpenVPN's TLS authentication.

use std::time::{Duration, SystemTime};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use serde::{Deserialize, Serialize};
use x509_cert::{Certificate as X509Certificate, der::Decode};

use crate::pq::{ACCEPTED_SIGNATURE_ALGORITHMS, CaSigningKey, ISSUANCE_ALGORITHM};
use crate::{CryptoError, Result};

fn days(validity_days: u32) -> Duration {
    Duration::from_secs(u64::from(validity_days) * 24 * 60 * 60)
}

fn cert_err(e: impl std::fmt::Display) -> CryptoError {
    CryptoError::CertificateError(e.to_string())
}

/// Certificate Authority for issuing client/server certificates
///
/// New CAs and every certificate they issue use ML-DSA-65. A CA loaded from
/// disk keeps its own key type, so a pre-migration Ed25519 CA still works
/// (its leaf certificates get ML-DSA keys but an Ed25519 signature) until
/// it is regenerated.
pub struct CertificateAuthority {
    /// Subject, key identifier and signing key used to sign certificates
    issuer: Issuer<'static, CaSigningKey>,
    /// CA certificate in PEM format, exactly as distributed to clients
    cert_pem: String,
}

impl CertificateAuthority {
    /// Create a new ML-DSA CA with the given parameters
    pub fn new(common_name: &str, organization: &str, validity_days: u32) -> Result<Self> {
        let key_pair = KeyPair::generate_for(ISSUANCE_ALGORITHM).map_err(cert_err)?;

        let mut params = CertificateParams::new(vec![]).map_err(cert_err)?;

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, common_name);
        dn.push(DnType::OrganizationName, organization);
        params.distinguished_name = dn;

        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];

        let now = SystemTime::now();
        params.not_before = now.into();
        params.not_after = (now + days(validity_days)).into();

        let ca_cert = params.self_signed(&key_pair).map_err(cert_err)?;
        let cert_pem = ca_cert.pem();

        Ok(Self {
            issuer: Issuer::new(params, CaSigningKey::Rcgen(key_pair)),
            cert_pem,
        })
    }

    /// Load CA from PEM-encoded certificate and private key
    ///
    /// Accepts ML-DSA keys and, for pre-migration CAs, Ed25519 keys. Issued
    /// certificates name the loaded certificate's exact subject as issuer.
    /// Fails if the CA certificate is expired.
    pub fn from_pem(cert_pem: &str, key_pem: &str) -> Result<Self> {
        let key = CaSigningKey::from_pem(key_pem)?;
        let issuer = Issuer::from_ca_cert_pem(cert_pem, key).map_err(cert_err)?;

        Certificate {
            cert_pem: cert_pem.to_string(),
            key_pem: String::new(),
            ca_pem: cert_pem.to_string(),
        }
        .validate_expiration()?;

        Ok(Self {
            issuer,
            cert_pem: cert_pem.to_string(),
        })
    }

    /// Get CA certificate in PEM format
    pub fn certificate_pem(&self) -> &str {
        &self.cert_pem
    }

    /// Get CA private key in PEM format
    pub fn private_key_pem(&self) -> String {
        self.issuer.key().serialize_pem()
    }

    /// Whether this CA signs with a post-quantum (ML-DSA) key
    pub fn is_post_quantum(&self) -> bool {
        self.issuer.key().is_post_quantum()
    }

    /// Issue a server certificate
    pub fn issue_server_certificate(
        &self,
        common_name: &str,
        san_dns: &[String],
        san_ips: &[std::net::IpAddr],
        validity_days: u32,
    ) -> Result<Certificate> {
        let mut sans: Vec<SanType> = san_dns
            .iter()
            .filter_map(|s| s.clone().try_into().ok().map(SanType::DnsName))
            .collect();
        for ip in san_ips {
            sans.push(SanType::IpAddress(*ip));
        }

        // ML-DSA keys can only sign, so DigitalSignature is the sole key usage
        // (TLS 1.3 never needs KeyEncipherment).
        self.issue(
            common_name,
            sans,
            ExtendedKeyUsagePurpose::ServerAuth,
            validity_days,
        )
    }

    /// Issue a client certificate
    pub fn issue_client_certificate(
        &self,
        common_name: &str,
        email: Option<&str>,
        validity_days: u32,
    ) -> Result<Certificate> {
        self.issue(
            common_name,
            email_san(email),
            ExtendedKeyUsagePurpose::ClientAuth,
            validity_days,
        )
    }

    fn issue(
        &self,
        common_name: &str,
        sans: Vec<SanType>,
        usage: ExtendedKeyUsagePurpose,
        validity_days: u32,
    ) -> Result<Certificate> {
        let key = KeyPair::generate_for(ISSUANCE_ALGORITHM).map_err(cert_err)?;

        let mut params = CertificateParams::new(vec![]).map_err(cert_err)?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, common_name);
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![usage];
        params.subject_alt_names = sans;

        let now = SystemTime::now();
        params.not_before = now.into();
        params.not_after = (now + days(validity_days)).into();

        let cert = params.signed_by(&key, &self.issuer).map_err(cert_err)?;

        Ok(Certificate {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            ca_pem: self.cert_pem.clone(),
        })
    }
}

fn pem_der(pem_str: &str, what: &str) -> Result<rustls_pki_types::CertificateDer<'static>> {
    let block = pem::parse(pem_str)
        .map_err(|e| CryptoError::InvalidPem(format!("Failed to parse {what} PEM: {e}")))?;
    Ok(rustls_pki_types::CertificateDer::from(
        block.into_contents(),
    ))
}

fn email_san(email: Option<&str>) -> Vec<SanType> {
    email
        .and_then(|e| e.to_string().try_into().ok())
        .map(|ia5| vec![SanType::Rfc822Name(ia5)])
        .unwrap_or_default()
}

/// Issued certificate with private key
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Certificate {
    /// Certificate in PEM format
    pub cert_pem: String,
    /// Private key in PEM format
    pub key_pem: String,
    /// CA certificate in PEM format
    pub ca_pem: String,
}

impl Certificate {
    /// Generate an OpenVPN-compatible inline config snippet
    pub fn to_ovpn_inline(&self) -> String {
        format!(
            "<ca>\n{}</ca>\n\n<cert>\n{}</cert>\n\n<key>\n{}</key>",
            self.ca_pem.trim(),
            self.cert_pem.trim(),
            self.key_pem.trim()
        )
    }

    /// Validate that the certificate is not expired
    ///
    /// Checks both not_before and not_after dates against the current time.
    pub fn validate_expiration(&self) -> Result<()> {
        let pem_data = pem::parse(self.cert_pem.as_str()).map_err(|e| {
            CryptoError::InvalidPem(format!("Failed to parse certificate PEM: {}", e))
        })?;

        let cert = X509Certificate::from_der(pem_data.contents()).map_err(|e| {
            CryptoError::CertificateError(format!("Failed to parse certificate: {}", e))
        })?;

        let validity = &cert.tbs_certificate.validity;
        let now = SystemTime::now();

        // Convert Time to SystemTime by converting through unix timestamp
        // x509-cert's Time type returns Duration directly from to_unix_duration()
        let not_before_secs = validity.not_before.to_unix_duration().as_secs();
        let not_before_time = SystemTime::UNIX_EPOCH + Duration::from_secs(not_before_secs);

        let not_after_secs = validity.not_after.to_unix_duration().as_secs();
        let not_after_time = SystemTime::UNIX_EPOCH + Duration::from_secs(not_after_secs);

        if now < not_before_time {
            return Err(CryptoError::CertificateError(
                "Certificate not yet valid".to_string(),
            ));
        }

        if now > not_after_time {
            return Err(CryptoError::CertificateError(
                "Certificate expired".to_string(),
            ));
        }

        Ok(())
    }

    /// Validate that the certificate is signed by the expected CA
    ///
    /// Verifies the signature chain to `ca_pem` with webpki, accepting only
    /// [`ACCEPTED_SIGNATURE_ALGORITHMS`] (ML-DSA, plus Ed25519 during
    /// migration). The certificate must be valid for TLS client or server
    /// authentication.
    pub fn validate_chain(&self) -> Result<()> {
        let cert_der = pem_der(&self.cert_pem, "certificate")?;
        let ca_der = pem_der(&self.ca_pem, "CA certificate")?;

        let anchor = webpki::anchor_from_trusted_cert(&ca_der)
            .map_err(|e| cert_err(format!("Invalid CA certificate: {e:?}")))?;
        let end_entity = webpki::EndEntityCert::try_from(&cert_der)
            .map_err(|e| cert_err(format!("Invalid certificate: {e:?}")))?;

        let now = rustls_pki_types::UnixTime::now();
        let verify = |usage| {
            end_entity.verify_for_usage(
                ACCEPTED_SIGNATURE_ALGORITHMS,
                std::slice::from_ref(&anchor),
                &[],
                now,
                usage,
                None,
                None,
            )
        };
        match verify(webpki::KeyUsage::client_auth()) {
            Ok(_) => Ok(()),
            Err(_) => verify(webpki::KeyUsage::server_auth())
                .map(|_| ())
                .map_err(|e| cert_err(format!("Certificate chain invalid: {e:?}"))),
        }
    }

    /// Validate both expiration and chain
    pub fn validate(&self) -> Result<()> {
        self.validate_expiration()?;
        self.validate_chain()?;
        Ok(())
    }

    /// Load and validate a certificate from PEM strings
    pub fn from_pem(cert_pem: &str, key_pem: &str, ca_pem: &str) -> Result<Self> {
        let cert = Self {
            cert_pem: cert_pem.to_string(),
            key_pem: key_pem.to_string(),
            ca_pem: ca_pem.to_string(),
        };
        cert.validate()?;
        Ok(cert)
    }
}

/// Certificate signing request (for external CAs)
#[derive(Clone, Serialize, Deserialize)]
pub struct CertificateRequest {
    /// CSR in PEM format
    pub csr_pem: String,
    /// Private key in PEM format (keep secret!)
    pub key_pem: String,
}

impl CertificateRequest {
    /// Create a new CSR for a client
    pub fn new_client(common_name: &str, email: Option<&str>) -> Result<Self> {
        let key_pair = KeyPair::generate_for(ISSUANCE_ALGORITHM).map_err(cert_err)?;
        let sans = email_san(email);

        let mut params = CertificateParams::new(vec![])
            .map_err(|e| CryptoError::CertificateError(e.to_string()))?;

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, common_name);
        params.distinguished_name = dn;
        params.subject_alt_names = sans;

        // Generate self-signed cert (as placeholder for CSR)
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| CryptoError::CertificateError(e.to_string()))?;

        Ok(Self {
            csr_pem: cert.pem(), // Note: rcgen doesn't have separate CSR, this is a placeholder
            key_pem: key_pair.serialize_pem(),
        })
    }
}

/// Generate a tls-auth/tls-crypt static key
pub fn generate_static_key() -> [u8; 256] {
    crate::random_bytes()
}

/// Format static key in OpenVPN ta.key format
pub fn format_static_key(key: &[u8; 256]) -> String {
    let mut output = String::new();
    output.push_str("#\n");
    output.push_str("# 2048 bit OpenVPN static key\n");
    output.push_str("#\n");
    output.push_str("-----BEGIN OpenVPN Static key V1-----\n");

    // Format as hex, 16 bytes per line
    for chunk in key.chunks(16) {
        for byte in chunk {
            output.push_str(&format!("{:02x}", byte));
        }
        output.push('\n');
    }

    output.push_str("-----END OpenVPN Static key V1-----\n");
    output
}

/// Parse OpenVPN static key format
pub fn parse_static_key(pem: &str) -> Result<[u8; 256]> {
    let mut key = [0u8; 256];
    let mut offset = 0;

    for line in pem.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with('-') || line.is_empty() {
            continue;
        }

        // Parse hex line
        for i in (0..line.len()).step_by(2) {
            if offset >= 256 {
                break;
            }
            if i + 2 > line.len() {
                break;
            }
            let byte = u8::from_str_radix(&line[i..i + 2], 16)
                .map_err(|_| CryptoError::InvalidPem("Invalid hex in static key".into()))?;
            key[offset] = byte;
            offset += 1;
        }
    }

    if offset != 256 {
        return Err(CryptoError::InvalidPem(format!(
            "Static key wrong length: expected 256, got {}",
            offset
        )));
    }

    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ca_creation() {
        let ca = CertificateAuthority::new("CoreVPN CA", "CoreVPN", 365).unwrap();

        let cert_pem = ca.certificate_pem();
        assert!(cert_pem.contains("BEGIN CERTIFICATE"));

        let key_pem = ca.private_key_pem();
        assert!(key_pem.contains("BEGIN PRIVATE KEY"));
    }

    #[test]
    fn test_server_certificate() {
        let ca = CertificateAuthority::new("CoreVPN CA", "CoreVPN", 365).unwrap();

        let cert = ca
            .issue_server_certificate(
                "vpn.example.com",
                &["vpn.example.com".to_string()],
                &["10.8.0.1".parse().unwrap()],
                90,
            )
            .unwrap();

        assert!(cert.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(cert.key_pem.contains("BEGIN PRIVATE KEY"));
    }

    #[test]
    fn test_client_certificate() {
        let ca = CertificateAuthority::new("CoreVPN CA", "CoreVPN", 365).unwrap();

        let cert = ca
            .issue_client_certificate("user@example.com", Some("user@example.com"), 30)
            .unwrap();

        let ovpn = cert.to_ovpn_inline();
        assert!(ovpn.contains("<ca>"));
        assert!(ovpn.contains("<cert>"));
        assert!(ovpn.contains("<key>"));
    }

    fn is_ml_dsa_65(cert_pem: &str) -> bool {
        let der = pem::parse(cert_pem).unwrap();
        let cert = X509Certificate::from_der(der.contents()).unwrap();
        // id-ml-dsa-65 (FIPS 204)
        cert.tbs_certificate
            .subject_public_key_info
            .algorithm
            .oid
            .to_string()
            == "2.16.840.1.101.3.4.3.18"
    }

    #[test]
    fn test_issued_certificates_are_ml_dsa_and_verify() {
        let ca = CertificateAuthority::new("CoreVPN CA", "CoreVPN", 365).unwrap();
        assert!(ca.is_post_quantum());
        assert!(is_ml_dsa_65(ca.certificate_pem()));

        let server = ca
            .issue_server_certificate("vpn.example.com", &["vpn.example.com".into()], &[], 90)
            .unwrap();
        let client = ca.issue_client_certificate("alice", None, 30).unwrap();
        for cert in [&server, &client] {
            assert!(is_ml_dsa_65(&cert.cert_pem));
            cert.validate().unwrap();
        }
    }

    #[test]
    fn test_ca_reloaded_from_pem_keeps_issuing() {
        let original = CertificateAuthority::new("CoreVPN CA", "Example Org", 365).unwrap();
        let reloaded =
            CertificateAuthority::from_pem(original.certificate_pem(), &original.private_key_pem())
                .unwrap();
        assert!(reloaded.is_post_quantum());

        // The issuer name must be the original CA's full subject (CN and O),
        // or chain building fails.
        let client = reloaded.issue_client_certificate("bob", None, 30).unwrap();
        client.validate().unwrap();
    }

    #[test]
    fn test_legacy_ed25519_ca_still_issues_verifiable_certs() {
        let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = CertificateParams::new(vec![]).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "Legacy CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let ca_pem = params.self_signed(&key).unwrap().pem();

        let ca = CertificateAuthority::from_pem(&ca_pem, &key.serialize_pem()).unwrap();
        assert!(!ca.is_post_quantum());

        let client = ca.issue_client_certificate("carol", None, 30).unwrap();
        assert!(is_ml_dsa_65(&client.cert_pem));
        client.validate().unwrap();
    }

    #[test]
    fn test_validate_chain_rejects_foreign_ca() {
        let ca = CertificateAuthority::new("CoreVPN CA", "CoreVPN", 365).unwrap();
        // Same subject, different key: an issuer-name comparison would pass.
        let impostor = CertificateAuthority::new("CoreVPN CA", "CoreVPN", 365).unwrap();

        let mut cert = impostor
            .issue_client_certificate("mallory", None, 30)
            .unwrap();
        cert.ca_pem = ca.certificate_pem().to_string();
        assert!(cert.validate_chain().is_err());
    }

    #[test]
    fn test_static_key_roundtrip() {
        let key = generate_static_key();
        let formatted = format_static_key(&key);
        let parsed = parse_static_key(&formatted).unwrap();
        assert_eq!(key, parsed);
    }
}

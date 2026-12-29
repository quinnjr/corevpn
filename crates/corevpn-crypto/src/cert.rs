//! X.509 Certificate generation and management
//!
//! Generates certificates compatible with OpenVPN's TLS authentication.

use std::time::{Duration, SystemTime};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use serde::{Deserialize, Serialize};
use x509_cert::{Certificate as X509Certificate, der::Decode};

use crate::pq::{ACCEPTED_SIGNATURE_ALGORITHMS, CaSigningKey, ISSUANCE_ALGORITHM};
use crate::{CryptoError, Result};

/// How far `not_before` is set in the past, so hosts whose clocks lag the
/// issuer's accept a fresh certificate
const CLOCK_SKEW_MARGIN: Duration = Duration::from_secs(3600);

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
        // Backdated: a host whose clock runs behind the issuer's must not
        // reject a certificate issued moments ago as not yet valid
        params.not_before = (now - CLOCK_SKEW_MARGIN).into();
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

        // Only keys whose signatures the TLS layer accepts: certificates
        // from e.g. an ECDSA or RSA CA could never connect
        if !key.is_post_quantum() && rcgen::PublicKeyData::algorithm(&key) != &rcgen::PKCS_ED25519 {
            return Err(CryptoError::CertificateError(
                "unsupported CA key: CoreVPN accepts ML-DSA (or, during migration, Ed25519) \
                 CAs only; create a new CA with `corevpn-server setup`"
                    .into(),
            ));
        }

        // The certificate must be one to issue from: its first PEM block a
        // CERTIFICATE, of a self-signed CA, valid now (see
        // check_ca_certificate)
        check_ca_certificate(cert_pem)?;
        let der = pem::parse(cert_pem).map_err(|e| {
            CryptoError::InvalidPem(format!("Failed to parse CA certificate PEM: {}", e))
        })?;
        let parsed = X509Certificate::from_der(der.contents()).map_err(cert_err)?;
        // The key must be the certificate's: a mismatched pair (e.g. restored
        // from different backups) would issue certificates nothing verifies
        let cert_key = parsed
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .raw_bytes();
        if cert_key != rcgen::PublicKeyData::der_bytes(&key) {
            return Err(CryptoError::CertificateError(
                "the CA private key does not belong to the CA certificate".into(),
            ));
        }

        let issuer = Issuer::from_ca_cert_pem(cert_pem, key).map_err(cert_err)?;

        // (only the one certificate checked against the key, re-encoded:
        // never other blocks or text the file holds, e.g. another CA a
        // writer of ca.crt appended, which client configs would trust. A
        // chain to a root, e.g. for an intermediate CA, is not carried
        // either: ca.crt is the VPN server's to write, so nothing in it but
        // the certificate the key proves can be trusted; only a
        // self-signed CA is taken, above)
        // (with LF line endings, as the rest of a client config)
        let cert_pem = pem::encode_config(
            &pem::Pem::new("CERTIFICATE", der.contents()),
            pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF),
        );

        // (current: checked with the rest by check_ca_certificate, above)
        Ok(Self { issuer, cert_pem })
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
            None,
        )
    }

    /// Issue a client certificate in revocation generation 0.
    ///
    /// Only for a name that was never revoked: a revoked name's generation-0
    /// certificates are all revoked. To issue for any name, use
    /// [`Self::issue_client_certificate_for_generation`] with the revocation
    /// list's current generation for the name (as corevpn-config's
    /// `ConfigGenerator` does).
    pub fn issue_client_certificate(
        &self,
        common_name: &str,
        email: Option<&str>,
        validity_days: u32,
    ) -> Result<Certificate> {
        self.issue_client_certificate_for_generation(common_name, email, validity_days, 0)
    }

    /// Issue a client certificate carrying a revocation generation.
    ///
    /// Revoking a name revokes every generation issued to it so far; a
    /// reissue uses the next generation. Read back with
    /// [`CertificateIdentity::revocation_generation`].
    pub fn issue_client_certificate_for_generation(
        &self,
        common_name: &str,
        email: Option<&str>,
        validity_days: u32,
        generation: u64,
    ) -> Result<Certificate> {
        if generation > MAX_GENERATION {
            return Err(CryptoError::CertificateError(format!(
                "revocation generation {generation} is out of range"
            )));
        }
        self.issue(
            common_name,
            email_san(email)?,
            ExtendedKeyUsagePurpose::ClientAuth,
            validity_days,
            Some(generation_serial(generation)),
        )
    }

    fn issue(
        &self,
        common_name: &str,
        sans: Vec<SanType>,
        usage: ExtendedKeyUsagePurpose,
        validity_days: u32,
        serial: Option<SerialNumber>,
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
        // Backdated: a host whose clock runs behind the issuer's must not
        // reject a certificate issued moments ago as not yet valid
        params.not_before = (now - CLOCK_SKEW_MARGIN).into();
        params.not_after = (now + days(validity_days)).into();
        params.serial_number = serial;

        let cert = params.signed_by(&key, &self.issuer).map_err(cert_err)?;

        Ok(Certificate {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            ca_pem: self.cert_pem.clone(),
        })
    }
}

/// Common Name every CA reloaded from disk was given before the
/// post-quantum release: the old `from_pem` failed to read the real subject,
/// so it signed client certificates with this issuer name instead.
const LEGACY_RELOADED_CA_CN: &str = "CoreVPN CA";

/// Trust anchors for verifying client certificates issued by `ca_der`.
///
/// Besides the CA itself, this includes a compatibility anchor: the CA's own
/// public key under the subject `CN=CoreVPN CA`. Client certificates issued
/// before the post-quantum release by a CA reloaded from disk name that
/// subject as issuer (see `LEGACY_RELOADED_CA_CN`). They are still signed
/// by the real CA key, so only the CA can have produced them.
pub fn client_trust_anchors(
    ca_der: &rustls_pki_types::CertificateDer<'_>,
) -> Result<Vec<rustls_pki_types::TrustAnchor<'static>>> {
    let anchor = webpki::anchor_from_trusted_cert(ca_der)
        .map_err(|e| cert_err(format!("Invalid CA certificate: {e:?}")))?
        .to_owned();

    // Encode the legacy subject the way rcgen did, by building a throwaway
    // certificate with it.
    let mut params = CertificateParams::new(vec![]).map_err(cert_err)?;
    params
        .distinguished_name
        .push(DnType::CommonName, LEGACY_RELOADED_CA_CN);
    let throwaway_key = KeyPair::generate_for(&rcgen::PKCS_ED25519).map_err(cert_err)?;
    let throwaway = params.self_signed(&throwaway_key).map_err(cert_err)?;
    let legacy_subject = webpki::anchor_from_trusted_cert(throwaway.der())
        .map_err(|e| cert_err(format!("{e:?}")))?
        .subject
        .to_vec();

    let mut anchors = vec![anchor.clone()];
    if anchor.subject.as_ref() != legacy_subject.as_slice() {
        anchors.push(rustls_pki_types::TrustAnchor {
            subject: legacy_subject.into(),
            subject_public_key_info: anchor.subject_public_key_info.clone(),
            name_constraints: None,
        });
    }
    Ok(anchors)
}

/// First byte of a serial number that carries a revocation generation
const GENERATION_SERIAL_MARKER: u8 = 0x43;
/// Length of such a serial: marker, 8 random bytes, 8-byte generation.
///
/// Older certificates have rcgen's default serial (20 hash bytes, top bit
/// cleared, leading zero bytes dropped), which can have this length and
/// marker too (about 2^-31 per certificate). Read as a generation, such a
/// hash is almost surely above [`MAX_GENERATION`], so it is taken for a
/// legacy serial (generation 0, revocable) instead.
const GENERATION_SERIAL_LEN: usize = 17;

/// Largest generation a serial is trusted to carry. Generations count the
/// revocations of one name, so they never get anywhere near it.
const MAX_GENERATION: u64 = u32::MAX as u64;

/// A unique serial number that carries `generation`
fn generation_serial(generation: u64) -> SerialNumber {
    let mut serial = Vec::with_capacity(GENERATION_SERIAL_LEN);
    serial.push(GENERATION_SERIAL_MARKER);
    serial.extend_from_slice(&crate::random_bytes::<8>());
    serial.extend_from_slice(&generation.to_be_bytes());
    SerialNumber::from(serial)
}

/// The generation in a serial made by [`generation_serial`]; 0 for others
fn serial_generation(serial: &[u8]) -> u64 {
    if serial.len() != GENERATION_SERIAL_LEN || serial[0] != GENERATION_SERIAL_MARKER {
        return 0;
    }
    let mut generation = [0; 8];
    generation.copy_from_slice(&serial[GENERATION_SERIAL_LEN - 8..]);
    let generation = u64::from_be_bytes(generation);
    if generation > MAX_GENERATION {
        // A legacy hash serial that happens to look like ours
        return 0;
    }
    generation
}

/// Identity fields of a certificate, for authorization decisions
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateIdentity {
    /// Subject Common Name, if present
    pub common_name: Option<String>,
    /// Revocation generation the certificate was issued in (0 for
    /// certificates issued without one, e.g. before revocation existed)
    pub revocation_generation: u64,
}

impl CertificateIdentity {
    /// Parse the identity from a DER certificate
    pub fn from_der(der: &[u8]) -> Result<Self> {
        use x509_cert::der::asn1::{Ia5StringRef, PrintableStringRef, Utf8StringRef};
        use x509_cert::der::oid::ObjectIdentifier;

        const COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");

        let cert = X509Certificate::from_der(der).map_err(cert_err)?;
        let common_name = cert
            .tbs_certificate()
            .subject()
            .iter()
            .find(|atv| atv.oid == COMMON_NAME)
            .and_then(|atv| {
                let value = &atv.value;
                value
                    .decode_as::<Utf8StringRef<'_>>()
                    .map(|s| s.to_string())
                    .or_else(|_| {
                        value
                            .decode_as::<PrintableStringRef<'_>>()
                            .map(|s| s.to_string())
                    })
                    .or_else(|_| value.decode_as::<Ia5StringRef<'_>>().map(|s| s.to_string()))
                    .ok()
            });
        Ok(Self {
            common_name,
            revocation_generation: serial_generation(
                cert.tbs_certificate().serial_number().as_bytes(),
            ),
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

/// The certificate's email entry for `email`: none without one, and an
/// error for one an IA5String cannot hold (e.g. non-ASCII), never dropped
fn email_san(email: Option<&str>) -> Result<Vec<SanType>> {
    let Some(email) = email else {
        return Ok(Vec::new());
    };
    let ia5 = email.to_string().try_into().map_err(|_| {
        CryptoError::CertificateError(format!(
            "Email {email:?} cannot be put in a certificate (ASCII only)"
        ))
    })?;
    Ok(vec![SanType::Rfc822Name(ia5)])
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

    /// When the certificate stops being valid
    pub fn not_after(&self) -> Result<SystemTime> {
        let pem_data = pem::parse(self.cert_pem.as_str()).map_err(|e| {
            CryptoError::InvalidPem(format!("Failed to parse certificate PEM: {}", e))
        })?;
        let cert = X509Certificate::from_der(pem_data.contents()).map_err(|e| {
            CryptoError::CertificateError(format!("Failed to parse certificate: {}", e))
        })?;
        Ok(SystemTime::UNIX_EPOCH
            + cert
                .tbs_certificate()
                .validity()
                .not_after
                .to_unix_duration())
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

        let validity = cert.tbs_certificate().validity();
        let now = SystemTime::now();

        // Convert Time to SystemTime by converting through unix timestamp
        // x509-cert's Time type returns Duration directly from to_unix_duration()
        let not_before_secs = validity.not_before.to_unix_duration().as_secs();
        let not_before_time = SystemTime::UNIX_EPOCH + Duration::from_secs(not_before_secs);

        let not_after_secs = validity.not_after.to_unix_duration().as_secs();
        let not_after_time = SystemTime::UNIX_EPOCH + Duration::from_secs(not_after_secs);

        if now < not_before_time {
            return Err(CryptoError::CertificateError(NOT_YET_VALID.to_string()));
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

        // Includes the compatibility anchor for pre-upgrade client certs
        let anchors = client_trust_anchors(&ca_der)?;
        let end_entity = webpki::EndEntityCert::try_from(&cert_der)
            .map_err(|e| cert_err(format!("Invalid certificate: {e:?}")))?;

        let now = rustls_pki_types::UnixTime::now();
        let verify = |usage| {
            end_entity
                .verify_for_usage(
                    ACCEPTED_SIGNATURE_ALGORITHMS,
                    &anchors,
                    &[],
                    now,
                    usage,
                    None,
                    None,
                )
                .map(|_| ())
        };
        match (
            verify(webpki::KeyUsage::client_auth()),
            verify(webpki::KeyUsage::server_auth()),
        ) {
            (Ok(()), _) | (_, Ok(())) => Ok(()),
            (Err(client), Err(server)) => Err(cert_err(format!(
                "Certificate chain invalid (as client: {client:?}; as server: {server:?})"
            ))),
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
        let sans = email_san(email)?;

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

/// Parse OpenVPN static key format: exactly 256 bytes of hex (512 digits,
/// blanks and line breaks between them skipped, as OpenVPN skips them)
/// between the BEGIN and END lines. Text before BEGIN and after END
/// is ignored, as OpenVPN ignores it: only the parsed bytes are returned,
/// so nothing else in the file can reach a client config. A file with no
/// BEGIN line at all, as older versions read it (e.g. a key pasted into a
/// Secret without its armor), is the 512 digits alone, comment (`#`) and
/// marker (`-`) lines skipped, and nothing else.
pub fn parse_static_key(pem: &str) -> Result<[u8; 256]> {
    const BEGIN: &str = "-----BEGIN OpenVPN Static key V1-----";
    const END: &str = "-----END OpenVPN Static key V1-----";
    let invalid =
        |what: &str| CryptoError::InvalidPem(format!("Not an OpenVPN static key: {what}"));
    let mut key = [0u8; 256];
    // (hex digits read so far: like OpenVPN, a byte may be split across
    // lines or blanks, so digits are counted, not bytes per line)
    let mut digits = 0usize;
    // 0: before BEGIN, 1: inside, 2: after END
    let armored = pem.lines().any(|l| l.trim() == BEGIN);
    let mut state = if armored { 0 } else { 1 };

    for line in pem.lines() {
        let line = line.trim();
        match state {
            // (text around the block, e.g. a note, is ignored, as OpenVPN
            // ignores it: only the parsed bytes are ever used)
            0 | 2 => {
                if state == 0 && line == BEGIN {
                    state = 1;
                }
            }
            _ => {
                if armored && line == END {
                    state = 2;
                    continue;
                }
                // (a comment line inside the block, as older versions read
                // it: skipped, so a key that loaded before still does; and,
                // with no armor, a marker line, as they skipped it too)
                if line.starts_with('#') || (!armored && line.starts_with('-')) {
                    continue;
                }
                // (hex digits, with ASCII blanks between them skipped, as
                // OpenVPN skips them; anything else is not a static key)
                for b in line.bytes() {
                    if b.is_ascii_whitespace() || b == 0x0b {
                        continue;
                    }
                    let nibble = match b {
                        b'0'..=b'9' => b - b'0',
                        b'a'..=b'f' => b - b'a' + 10,
                        b'A'..=b'F' => b - b'A' + 10,
                        _ => {
                            return Err(CryptoError::InvalidPem(
                                "Invalid hex in static key".into(),
                            ));
                        }
                    };
                    if digits >= 512 {
                        return Err(invalid("more than 256 bytes"));
                    }
                    key[digits / 2] = (key[digits / 2] << 4) | nibble;
                    digits += 1;
                }
            }
        }
    }

    if state == 0 {
        return Err(invalid("no BEGIN line"));
    }
    if armored && state != 2 {
        return Err(invalid("no END line"));
    }
    if digits != 512 {
        return Err(CryptoError::InvalidPem(format!(
            "Static key wrong length: expected 512 hex digits, got {digits}"
        )));
    }

    Ok(key)
}

/// Whether `cert_pem`, a CA certificate file, is one CoreVPN can issue
/// from, as [`CertificateAuthority::from_pem`] checks it without its key
/// (e.g. at the web UI's start, to say at once what every issue would
/// fail on): its first PEM block a CERTIFICATE, of a self-signed CA
/// (allowed to sign certificates), valid now
pub fn check_ca_certificate(cert_pem: &str) -> Result<()> {
    let der = pem::parse(cert_pem).map_err(|e| {
        CryptoError::InvalidPem(format!("Failed to parse CA certificate PEM: {}", e))
    })?;
    // (a CERTIFICATE block only: one labelled otherwise, e.g. `TRUSTED
    // CERTIFICATE` or a key, is refused, as OpenVPN and OpenSSL refuse
    // it, never relabelled into client configs)
    if der.tag() != "CERTIFICATE" {
        return Err(CryptoError::InvalidPem(format!(
            "the CA certificate's PEM block is labelled {:?}, not CERTIFICATE",
            der.tag()
        )));
    }
    let parsed = X509Certificate::from_der(der.contents()).map_err(cert_err)?;
    // (a self-signed CA only: client configs carry just this one
    // certificate, so an intermediate's would hold no root to verify
    // the server's chain up to; refused rather than issuing configs
    // that cannot connect)
    let (issuer, subject) = (
        parsed.tbs_certificate().issuer(),
        parsed.tbs_certificate().subject(),
    );
    // (the same name however its strings are encoded, e.g. a
    // PrintableString in one and a UTF8String in the other)
    if issuer != subject && !same_name(issuer, subject) {
        return Err(CryptoError::CertificateError(
            "the CA certificate is not self-signed (an intermediate CA?): CoreVPN \
             issues from a root CA only, whose certificate is the whole chain \
             client configs carry"
                .into(),
        ));
    }
    // (nor one another key signed under the same name, e.g. a root
    // re-signed by its predecessor: its authority key identifier, where it
    // and its subject key identifier are both given, names another key, so
    // OpenSSL looks for that issuer, as for an intermediate's)
    if signed_by_another(&parsed) {
        return Err(CryptoError::CertificateError(
            "the CA certificate is signed by another certificate than itself (its \
             authority key identifier names another key or serial number): CoreVPN issues \
             from a self-signed root CA only, whose certificate is the whole chain client \
             configs carry"
                .into(),
        ));
    }
    // (a CA's: a self-signed leaf, e.g. a server certificate put in its
    // place, issues configs no client verifies)
    if !is_ca(&parsed) {
        return Err(CryptoError::CertificateError(
            "the CA certificate is no CA's (basicConstraints without cA, or key usages \
             without keyCertSign): clients cannot verify what it issues"
                .into(),
        ));
    }
    // (current: an expired one, or one not valid yet, issues nothing)
    Certificate {
        cert_pem: pem::encode(&der),
        key_pem: String::new(),
        ca_pem: String::new(),
    }
    .validate_expiration()
}

const NOT_YET_VALID: &str = "Certificate not yet valid";

/// Whether `e` says a certificate starts later than now: from
/// [`check_ca_certificate`], one otherwise fine to issue from, which a
/// clock behind the one that made it gives (never a reason for a new CA)
pub fn is_not_yet_valid(e: &CryptoError) -> bool {
    matches!(e, CryptoError::CertificateError(m) if m == NOT_YET_VALID)
}

/// Whether `cert`'s authority key identifier names another issuer than
/// itself, as OpenSSL's X509_check_akid reads it: a key identifier other
/// than its subject key identifier (both given), an issuer serial number
/// other than its own, or an issuer name other than its own issuer
fn signed_by_another(cert: &X509Certificate) -> bool {
    use x509_cert::der::oid::AssociatedOid;
    use x509_cert::ext::pkix::{AuthorityKeyIdentifier, SubjectKeyIdentifier};
    let Some(extensions) = cert.tbs_certificate().extensions() else {
        return false;
    };
    let value = |oid| {
        extensions
            .iter()
            .find(|e| e.extn_id == oid)
            .map(|e| e.extn_value.as_bytes())
    };
    let Some(akid) =
        value(AuthorityKeyIdentifier::OID).and_then(|v| AuthorityKeyIdentifier::from_der(v).ok())
    else {
        return false;
    };
    let skid =
        value(SubjectKeyIdentifier::OID).and_then(|v| SubjectKeyIdentifier::from_der(v).ok());
    let other_key = matches!(
        (&akid.key_identifier, &skid),
        (Some(a), Some(s)) if a.as_bytes() != s.0.as_bytes()
    );
    let other_serial = akid
        .authority_cert_serial_number
        .as_ref()
        .is_some_and(|serial| serial != cert.tbs_certificate().serial_number());
    // (the first issuer name it gives, as OpenSSL takes it: the issuer's
    // own issuer, here its own)
    let other_issuer = akid
        .authority_cert_issuer
        .as_ref()
        .and_then(|names| {
            names.iter().find_map(|n| match n {
                x509_cert::ext::pkix::name::GeneralName::DirectoryName(name) => Some(name),
                _ => None,
            })
        })
        .is_some_and(|name| {
            let issuer = cert.tbs_certificate().issuer();
            name != issuer && !same_name(name, issuer)
        });
    other_key || other_serial || other_issuer
}

/// Whether `cert`, self-signed, is a CA's, as OpenSSL's X509_check_ca
/// takes one: never with key usages that leave out keyCertSign; else as its
/// basicConstraints' cA says, where it has them; else a v1 certificate (a
/// self-signed v1 root), or one whose key usages give keyCertSign
fn is_ca(cert: &X509Certificate) -> bool {
    use x509_cert::der::oid::AssociatedOid;
    use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
    let value = |oid| {
        cert.tbs_certificate()
            .extensions()?
            .iter()
            .find(|e| e.extn_id == oid)
            .map(|e| e.extn_value.as_bytes())
    };
    let usages = value(KeyUsage::OID)
        .map(|v| KeyUsage::from_der(v).is_ok_and(|u| u.0.contains(KeyUsages::KeyCertSign)));
    if usages == Some(false) {
        return false;
    }
    match value(BasicConstraints::OID) {
        Some(v) => BasicConstraints::from_der(v).is_ok_and(|b| b.ca),
        None => {
            cert.tbs_certificate().version() == x509_cert::certificate::Version::V1
                || usages == Some(true)
        }
    }
}

/// An attribute of a name in canonical form: its OID's bytes, then its
/// folded text, or else its tag and bytes
type CanonicalAttribute = (
    Vec<u8>,
    Option<String>,
    Option<x509_cert::der::Tag>,
    Vec<u8>,
);

/// Whether `a` and `b` are one name however their strings are encoded:
/// the same attributes, by OID and decoded text (a PrintableString, an
/// IA5String, a UTF8String or a BMPString), folded as OpenSSL compares
/// names (ASCII case, and runs of ASCII blanks), RDN by RDN, each holding
/// the same attributes one to one; any other value the same bytes
fn same_name(a: &x509_cert::name::Name, b: &x509_cert::name::Name) -> bool {
    use x509_cert::der::{Tag, Tagged};
    // (as OpenSSL decodes them to compare: by universal tag; a
    // UniversalString, which der cannot parse, never gets here)
    let text = |any: &x509_cert::der::Any| -> Option<String> {
        match any.tag() {
            Tag::Utf8String | Tag::PrintableString | Tag::Ia5String | Tag::VisibleString => {
                std::str::from_utf8(any.value()).ok().map(str::to_string)
            }
            // (TeletexString, read as Latin-1, as OpenSSL reads it)
            Tag::TeletexString => Some(any.value().iter().map(|&b| char::from(b)).collect()),
            // (BMPString, UTF-16)
            Tag::BmpString => {
                let units = any.value();
                let (pairs, []) = units.as_chunks::<2>() else {
                    return None;
                };
                let units: Vec<u16> = pairs.iter().map(|&c| u16::from_be_bytes(c)).collect();
                String::from_utf16(&units).ok()
            }
            _ => None,
        }
    };
    // (folded as OpenSSL compares names: ASCII case, and ASCII blanks, a
    // vertical tab among them, at the ends and repeated inside; never other
    // letters or spaces)
    let fold = |t: String| {
        t.split(|c: char| c.is_ascii_whitespace() || c == '\x0b')
            .filter(|w| !w.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase()
    };
    let text = |any: &x509_cert::der::Any| text(any).map(fold);
    // (each RDN as OpenSSL compares it: its attributes in canonical form,
    // OID and folded text (or, for any other value, its tag and bytes),
    // sorted, duplicates kept: matched one to one)
    let canonical = |rdn: &x509_cert::name::RelativeDistinguishedName| {
        let mut attrs: Vec<CanonicalAttribute> = rdn
            .iter()
            .map(|x| {
                let oid = x.oid.as_bytes().to_vec();
                match text(&x.value) {
                    Some(t) => (oid, Some(t), None, Vec::new()),
                    None => (oid, None, Some(x.value.tag()), x.value.value().to_vec()),
                }
            })
            .collect();
        attrs.sort();
        attrs
    };
    a.len() == b.len()
        && a.iter_rdn()
            .zip(b.iter_rdn())
            .all(|(r, q)| canonical(r) == canonical(q))
}

#[cfg(test)]
mod tests {

    #[test]
    fn an_email_a_certificate_cannot_hold_is_refused_never_dropped() {
        assert!(super::email_san(None).unwrap().is_empty());
        assert_eq!(
            super::email_san(Some("alice@example.com")).unwrap().len(),
            1
        );
        assert!(super::email_san(Some("josé@example.com")).is_err());
    }
    use super::*;

    #[test]
    fn a_root_signed_by_another_key_under_its_name_is_refused() {
        let (own, other) = (
            KeyPair::generate_for(ISSUANCE_ALGORITHM).unwrap(),
            KeyPair::generate_for(ISSUANCE_ALGORITHM).unwrap(),
        );
        let params = || {
            let mut params = CertificateParams::new(vec![]).unwrap();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, "CoreVPN CA");
            params.distinguished_name = dn;
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.use_authority_key_identifier_extension = true;
            let now = SystemTime::now();
            params.not_before = (now - CLOCK_SKEW_MARGIN).into();
            params.not_after = (now + days(30)).into();
            params
        };
        let resigned = params()
            .signed_by(&own, &Issuer::new(params(), &other))
            .unwrap();
        let said = check_ca_certificate(&resigned.pem()).unwrap_err();
        assert!(said.to_string().contains("another certificate"), "{said}");
        // (an authority key identifier naming its issuer by serial number
        // alone, another than its own: refused; its own: taken)
        let by_serial = |serial: &[u8], issuer: Option<x509_cert::name::Name>| {
            use x509_cert::der::Encode;
            let akid = x509_cert::ext::pkix::AuthorityKeyIdentifier {
                key_identifier: None,
                authority_cert_issuer: issuer
                    .map(|name| vec![x509_cert::ext::pkix::name::GeneralName::DirectoryName(name)]),
                authority_cert_serial_number: Some(
                    x509_cert::serial_number::SerialNumber::new(serial).unwrap(),
                ),
            };
            let mut params = params();
            params.use_authority_key_identifier_extension = false;
            params.serial_number = Some(rcgen::SerialNumber::from_slice(&[0x05]));
            params.custom_extensions = vec![rcgen::CustomExtension::from_oid_content(
                &[2, 5, 29, 35],
                akid.to_der().unwrap(),
            )];
            params.self_signed(&own).unwrap()
        };
        assert!(check_ca_certificate(&by_serial(&[0x06], None).pem()).is_err());
        check_ca_certificate(&by_serial(&[0x05], None).pem()).unwrap();
        // (and by issuer name: another than its own refused, its own taken)
        use std::str::FromStr;
        let old = x509_cert::name::Name::from_str("CN=Old Root").unwrap();
        assert!(check_ca_certificate(&by_serial(&[0x05], Some(old)).pem()).is_err());
        // (its own however written: case and blanks folded)
        let own_name = x509_cert::name::Name::from_str("CN=coreVPN  ca").unwrap();
        check_ca_certificate(&by_serial(&[0x05], Some(own_name)).pem()).unwrap();
        // (its own: taken, key identifiers and all)
        let own_cert = params().self_signed(&own).unwrap();
        check_ca_certificate(&own_cert.pem()).unwrap();
    }

    #[test]
    fn a_self_signed_certificate_that_is_no_cas_is_refused() {
        let key = KeyPair::generate_for(ISSUANCE_ALGORITHM).unwrap();
        let base = || {
            let mut params = CertificateParams::new(vec![]).unwrap();
            let now = SystemTime::now();
            params.not_before = (now - CLOCK_SKEW_MARGIN).into();
            params.not_after = (now + days(30)).into();
            params
        };
        // (no basicConstraints cA)
        let leaf = base().self_signed(&key).unwrap();
        let said = check_ca_certificate(&leaf.pem()).unwrap_err();
        assert!(said.to_string().contains("no CA's"), "{said}");
        // (keyCertSign among its key usages, but no cA)
        let mut no_ca = base();
        no_ca.is_ca = IsCa::ExplicitNoCa;
        no_ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        assert!(check_ca_certificate(&no_ca.self_signed(&key).unwrap().pem()).is_err());
        // (a CA whose key usages leave out keyCertSign)
        let mut params = base();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let no_sign = params.self_signed(&key).unwrap();
        assert!(check_ca_certificate(&no_sign.pem()).is_err());
        // (with it, or no key usages at all: a CA's)
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        check_ca_certificate(&params.self_signed(&key).unwrap().pem()).unwrap();
        params.key_usages = Vec::new();
        check_ca_certificate(&params.self_signed(&key).unwrap().pem()).unwrap();
        // (re-encoded as OpenSSL would read it: no signature is checked here)
        // (changed as its TBSCertificate's DER fields, the version tagged
        // [0] and the extensions [3]; the rest keeps its bytes)
        use x509_cert::der::{Any, Encode, Tag, TagNumber, Tagged};
        let reencoded = |pem: String, change: &dyn Fn(&mut Vec<Any>)| {
            let mut cert = Vec::<Any>::from_der(pem::parse(pem).unwrap().contents()).unwrap();
            let mut tbs = cert[0].decode_as::<Vec<Any>>().unwrap();
            change(&mut tbs);
            cert[0] = Any::encode_from(&tbs).unwrap();
            pem::encode(&pem::Pem::new("CERTIFICATE", cert.to_der().unwrap()))
        };
        let is_field = |field: &Any, n: u32| {
            matches!(
                field.tag(),
                Tag::ContextSpecific { number, .. } if number == TagNumber(n)
            )
        };
        // (a v1 self-signed root, without extensions: a CA's, as OpenSSL
        // takes one; a v3 one without them: none)
        let v1 = reencoded(leaf.pem(), &|c| {
            c.retain(|f| !is_field(f, 0) && !is_field(f, 3));
        });
        check_ca_certificate(&v1).unwrap();
        let bare = reencoded(leaf.pem(), &|c| c.retain(|f| !is_field(f, 3)));
        assert!(check_ca_certificate(&bare).is_err());
        // (no basicConstraints, but keyCertSign among its key usages: a CA's)
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let usages_only = reencoded(params.self_signed(&key).unwrap().pem(), &|c| {
            use x509_cert::der::oid::AssociatedOid;
            let oid = x509_cert::ext::pkix::BasicConstraints::OID;
            let field = c.iter_mut().find(|f| is_field(f, 3)).unwrap();
            let mut extensions = x509_cert::ext::Extensions::from_der(field.value()).unwrap();
            extensions.retain(|e| e.extn_id != oid);
            *field = Any::new(field.tag(), extensions.to_der().unwrap()).unwrap();
        });
        check_ca_certificate(&usages_only).unwrap();
    }

    #[test]
    fn an_expired_ca_is_said_without_its_key() {
        let key = KeyPair::generate_for(ISSUANCE_ALGORITHM).unwrap();
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let now = SystemTime::now();
        params.not_before = (now - days(60)).into();
        params.not_after = (now - days(1)).into();
        let cert = params.self_signed(&key).unwrap();
        let said = check_ca_certificate(&cert.pem()).unwrap_err();
        assert!(said.to_string().contains("expired"), "{said}");
    }

    #[test]
    fn a_root_whose_names_are_encoded_differently_is_self_signed() {
        // (issuer a PrintableString, subject a UTF8String, of one name)
        let key = KeyPair::generate_for(ISSUANCE_ALGORITHM).unwrap();
        let ca_params = |value: rcgen::DnValue| {
            let mut params = CertificateParams::new(vec![]).unwrap();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, value);
            params.distinguished_name = dn;
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![
                KeyUsagePurpose::KeyCertSign,
                KeyUsagePurpose::DigitalSignature,
            ];
            let now = SystemTime::now();
            params.not_before = (now - CLOCK_SKEW_MARGIN).into();
            params.not_after = (now + days(30)).into();
            params
        };
        let printable = rcgen::DnValue::PrintableString("CoreVPN CA".try_into().unwrap());
        let issuer = Issuer::new(ca_params(printable), &key);
        let cert = ca_params(rcgen::DnValue::Utf8String("CoreVPN CA".into()))
            .signed_by(&key, &issuer)
            .unwrap();
        let parsed = X509Certificate::from_der(cert.der()).unwrap();
        assert_ne!(
            parsed.tbs_certificate().issuer(),
            parsed.tbs_certificate().subject()
        );
        check_ca_certificate(&cert.pem()).unwrap();
        CertificateAuthority::from_pem(&cert.pem(), &key.serialize_pem()).unwrap();
        // (an intermediate, still: refused without its key too)
        let root = CertificateAuthority::new("Root CA", "CoreVPN", 365).unwrap();
        let other = ca_params(rcgen::DnValue::Utf8String("Intermediate CA".into()))
            .signed_by(&key, &root.issuer)
            .unwrap();
        assert!(check_ca_certificate(&other.pem()).is_err());
        // (one name's value printed as another's, `CN=a, O=b` against CN
        // `a` and O `b`: never one name)
        let mut joined = DistinguishedName::new();
        joined.push(DnType::CommonName, "a, O=b");
        let mut split = DistinguishedName::new();
        split.push(DnType::CommonName, "a");
        split.push(DnType::OrganizationName, "b");
        let name = |dn: DistinguishedName| {
            let mut params = ca_params(rcgen::DnValue::Utf8String("x".into()));
            params.distinguished_name = dn;
            let cert = params.self_signed(&key).unwrap();
            X509Certificate::from_der(cert.der())
                .unwrap()
                .tbs_certificate()
                .subject()
                .clone()
        };
        let (joined_name, split_name) = (name(joined.clone()), name(split.clone()));
        assert!(!same_name(&joined_name, &split_name));
        // (nor through the CA check: an intermediate named one way by
        // its issuer named the other)
        let mut issuer_params = ca_params(rcgen::DnValue::Utf8String("x".into()));
        issuer_params.distinguished_name = split;
        let mut subject_params = ca_params(rcgen::DnValue::Utf8String("x".into()));
        subject_params.distinguished_name = joined;
        let issued = subject_params
            .signed_by(&key, &Issuer::new(issuer_params, &key))
            .unwrap();
        assert!(check_ca_certificate(&issued.pem()).is_err());
        // (the same text under another attribute, or one more RDN: never
        // one name)
        let dn = |pairs: &[(DnType, &str)]| {
            let mut dn = DistinguishedName::new();
            for (t, v) in pairs {
                dn.push(t.clone(), *v);
            }
            name(dn)
        };
        let cn_a = dn(&[(DnType::CommonName, "a")]);
        // (case and blanks folded, as OpenSSL compares names)
        assert!(same_name(
            &dn(&[(DnType::CommonName, "CoreVPN  CA ")]),
            &dn(&[(DnType::CommonName, "corevpn CA")])
        ));
        // (only ASCII: another letter's case, or a no-break space, never)
        assert!(!same_name(
            &dn(&[(DnType::CommonName, "\u{c4}rzte CA")]),
            &dn(&[(DnType::CommonName, "\u{e4}rzte CA")])
        ));
        assert!(!same_name(
            &dn(&[(DnType::CommonName, "a\u{a0}CA")]),
            &dn(&[(DnType::CommonName, "a CA")])
        ));
        // (an RDN of one attribute twice, in two encodings: never one of
        // it once)
        use std::str::FromStr;
        use x509_cert::der::asn1::{PrintableStringRef, Utf8StringRef};
        use x509_cert::der::{Encode, Tag};
        let once = x509_cert::name::Name::from_str("CN=a").unwrap();
        let cn = once.iter().next().unwrap().oid;
        let atv =
            |value: x509_cert::der::Any| x509_cert::attr::AttributeTypeAndValue { oid: cn, value };
        let printable =
            x509_cert::der::Any::encode_from(&PrintableStringRef::new("a").unwrap()).unwrap();
        let utf8 = x509_cert::der::Any::encode_from(&Utf8StringRef::new("a").unwrap()).unwrap();
        let rdn = |values: Vec<x509_cert::attr::AttributeTypeAndValue>| {
            let rdn = x509_cert::name::RelativeDistinguishedName::try_from(values).unwrap();
            let sequence = x509_cert::name::RdnSequence::from(vec![rdn]);
            x509_cert::name::Name::from_der(&sequence.to_der().unwrap()).unwrap()
        };
        let twice = rdn(vec![atv(printable.clone()), atv(utf8.clone())]);
        assert!(!same_name(&twice, &once));
        // (matched one to one: {a, a, b} is never {a, b, b})
        let b = x509_cert::name::Name::from_str("CN=b").unwrap();
        let cn_b = b.iter().next().unwrap().clone();
        let printable_b =
            x509_cert::der::Any::encode_from(&PrintableStringRef::new("b").unwrap()).unwrap();
        let aab = rdn(vec![
            atv(printable.clone()),
            atv(utf8.clone()),
            cn_b.clone(),
        ]);
        let abb = rdn(vec![atv(utf8.clone()), cn_b, atv(printable_b)]);
        assert!(!same_name(&aab, &abb));
        assert!(same_name(&aab, &aab));
        // (one name whose encodings order its RDN otherwise: still one)
        let utf8_b = x509_cert::der::Any::encode_from(&Utf8StringRef::new("b").unwrap()).unwrap();
        let printable_b =
            x509_cert::der::Any::encode_from(&PrintableStringRef::new("b").unwrap()).unwrap();
        let first = rdn(vec![atv(printable.clone()), atv(utf8_b)]);
        let second = rdn(vec![atv(utf8.clone()), atv(printable_b)]);
        assert!(same_name(&first, &second));
        // (one name in other string types, a vertical tab among its blanks)
        let typed = |tag: Tag, bytes: &[u8]| {
            rdn(vec![atv(
                x509_cert::der::Any::new(tag, bytes.to_vec()).unwrap()
            )])
        };
        let utf8_ca = typed(Tag::Utf8String, b"Caf\xc3\xa9 CA");
        assert!(same_name(
            &utf8_ca,
            &typed(Tag::TeletexString, b"Caf\xe9 CA")
        ));
        assert!(same_name(
            &typed(Tag::VisibleString, b"a\x0bCA"),
            &typed(Tag::Utf8String, b"a CA")
        ));
        assert!(same_name(&cn_a, &dn(&[(DnType::CommonName, "a")])));
        assert!(!same_name(&cn_a, &dn(&[(DnType::OrganizationName, "a")])));
        assert!(!same_name(
            &cn_a,
            &dn(&[(DnType::CommonName, "a"), (DnType::OrganizationName, "b")])
        ));
    }

    #[test]
    fn an_intermediate_ca_is_refused() {
        let root = CertificateAuthority::new("Root CA", "CoreVPN", 365).unwrap();
        let key = KeyPair::generate_for(ISSUANCE_ALGORITHM).unwrap();
        let mut params = CertificateParams::new(vec![]).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Intermediate CA");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let now = SystemTime::now();
        params.not_before = (now - CLOCK_SKEW_MARGIN).into();
        params.not_after = (now + days(30)).into();
        let cert = params.signed_by(&key, &root.issuer).unwrap();
        let chain = format!("{}{}", cert.pem(), root.certificate_pem());
        let refused = CertificateAuthority::from_pem(&chain, &key.serialize_pem());
        assert!(
            refused
                .err()
                .is_some_and(|e| e.to_string().contains("not self-signed"))
        );
    }

    #[test]
    fn a_ca_file_carries_only_its_own_certificate() {
        let ca = CertificateAuthority::new("CoreVPN CA", "CoreVPN", 365).unwrap();
        let other = CertificateAuthority::new("Other CA", "Other", 365).unwrap();
        // (another CA appended, and text around it)
        let text = format!(
            "{}{}trailing\n",
            ca.certificate_pem(),
            other.certificate_pem()
        );
        let loaded = CertificateAuthority::from_pem(&text, &ca.private_key_pem()).unwrap();
        assert_eq!(
            loaded
                .certificate_pem()
                .matches("BEGIN CERTIFICATE")
                .count(),
            1
        );
        assert_eq!(
            pem::parse(loaded.certificate_pem()).unwrap().contents(),
            pem::parse(ca.certificate_pem()).unwrap().contents()
        );
        assert!(!loaded.certificate_pem().contains("trailing"));
        assert!(!loaded.certificate_pem().contains('\r'));
        // (a block with more than the certificate in it, e.g. OpenSSL's
        // TRUSTED CERTIFICATE with its trust data: refused, never passed on)
        let mut extra = pem::parse(ca.certificate_pem())
            .unwrap()
            .contents()
            .to_vec();
        extra.extend_from_slice(&[0x30, 0x00]);
        let trusted = pem::encode(&pem::Pem::new("TRUSTED CERTIFICATE", extra));
        assert!(CertificateAuthority::from_pem(&trusted, &ca.private_key_pem()).is_err());
        // (the certificate alone, labelled otherwise: refused, never
        // relabelled CERTIFICATE)
        let der = pem::parse(ca.certificate_pem())
            .unwrap()
            .contents()
            .to_vec();
        let relabelled = pem::encode(&pem::Pem::new("TRUSTED CERTIFICATE", der));
        assert!(CertificateAuthority::from_pem(&relabelled, &ca.private_key_pem()).is_err());
    }

    #[test]
    fn certificates_are_valid_for_hosts_with_lagging_clocks() {
        let ca = CertificateAuthority::new("CA", "Org", 30).unwrap();
        let cert = ca.issue_client_certificate("alice", None, 30).unwrap();
        let pem_data = pem::parse(cert.cert_pem.as_str()).unwrap();
        let parsed = X509Certificate::from_der(pem_data.contents()).unwrap();
        let not_before = SystemTime::UNIX_EPOCH
            + Duration::from_secs(
                parsed
                    .tbs_certificate()
                    .validity()
                    .not_before
                    .to_unix_duration()
                    .as_secs(),
            );
        let lagging_clock = SystemTime::now() - Duration::from_secs(30 * 60);
        assert!(not_before <= lagging_clock);
    }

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
        cert.tbs_certificate()
            .subject_public_key_info()
            .algorithm
            .oid
            .to_string()
            == "2.16.840.1.101.3.4.3.18"
    }

    #[test]
    fn legacy_serials_resembling_generation_serials_read_as_generation_0() {
        let mut serial = vec![GENERATION_SERIAL_MARKER];
        serial.extend_from_slice(&[0x5a; 8]);
        serial.extend_from_slice(&[0x9a, 0x3f, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        assert_eq!(serial_generation(&serial), 0);
        // Real generation serials keep their generation
        let real = generation_serial(7);
        assert_eq!(serial_generation(real.as_ref()), 7);
    }

    #[test]
    fn test_ca_rejects_a_key_from_another_ca() {
        let ca = CertificateAuthority::new("CoreVPN CA", "CoreVPN", 365).unwrap();
        let other = CertificateAuthority::new("CoreVPN CA", "CoreVPN", 365).unwrap();
        assert!(
            CertificateAuthority::from_pem(ca.certificate_pem(), &ca.private_key_pem()).is_ok()
        );
        assert!(
            CertificateAuthority::from_pem(ca.certificate_pem(), &other.private_key_pem()).is_err()
        );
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

    /// A client certificate exactly as the pre-post-quantum code issued it:
    /// `setup` made the CA with its real subject, then `from_pem` reloaded it
    /// under `CN=CoreVPN CA` (same key) and signed the client with that.
    fn legacy_client_cert() -> (String, String) {
        use rcgen013 as old;
        let ca_key = old::KeyPair::generate_for(&old::PKCS_ED25519).unwrap();
        let mut ca_params = old::CertificateParams::new(vec![]).unwrap();
        ca_params
            .distinguished_name
            .push(old::DnType::CommonName, "Acme CA");
        ca_params
            .distinguished_name
            .push(old::DnType::OrganizationName, "Acme");
        ca_params.is_ca = old::IsCa::Ca(old::BasicConstraints::Unconstrained);
        let ca_pem = ca_params.self_signed(&ca_key).unwrap().pem();

        let mut reloaded = old::CertificateParams::new(vec![]).unwrap();
        reloaded
            .distinguished_name
            .push(old::DnType::CommonName, "CoreVPN CA");
        reloaded.is_ca = old::IsCa::Ca(old::BasicConstraints::Unconstrained);
        let reloaded = reloaded.self_signed(&ca_key).unwrap();

        let client_key = old::KeyPair::generate_for(&old::PKCS_ED25519).unwrap();
        let mut client = old::CertificateParams::new(vec![]).unwrap();
        client
            .distinguished_name
            .push(old::DnType::CommonName, "alice");
        client.extended_key_usages = vec![old::ExtendedKeyUsagePurpose::ClientAuth];
        let client_pem = client
            .signed_by(&client_key, &reloaded, &ca_key)
            .unwrap()
            .pem();
        (ca_pem, client_pem)
    }

    fn verify_client(client_pem: &str, anchors: &[rustls_pki_types::TrustAnchor<'_>]) -> bool {
        let der = pem_der(client_pem, "client").unwrap();
        webpki::EndEntityCert::try_from(&der)
            .unwrap()
            .verify_for_usage(
                ACCEPTED_SIGNATURE_ALGORITHMS,
                anchors,
                &[],
                rustls_pki_types::UnixTime::now(),
                webpki::KeyUsage::client_auth(),
                None,
                None,
            )
            .is_ok()
    }

    #[test]
    fn test_legacy_client_certs_chain_via_compat_anchor() {
        let (ca_pem, client_pem) = legacy_client_cert();
        let ca_der = pem_der(&ca_pem, "ca").unwrap();

        let real_only = [webpki::anchor_from_trusted_cert(&ca_der).unwrap()];
        assert!(
            !verify_client(&client_pem, &real_only),
            "bug no longer reproduced"
        );

        let anchors = client_trust_anchors(&ca_der).unwrap();
        assert_eq!(anchors.len(), 2);
        assert!(verify_client(&client_pem, &anchors));
    }

    #[test]
    fn test_compat_anchor_requires_the_real_ca_key() {
        let (_, client_pem) = legacy_client_cert();
        // A different CA: its compat anchor has the right name but wrong key.
        let (other_ca_pem, _) = legacy_client_cert();
        let anchors = client_trust_anchors(&pem_der(&other_ca_pem, "ca").unwrap()).unwrap();
        assert!(!verify_client(&client_pem, &anchors));
    }

    #[test]
    fn test_certificate_identity() {
        let ca = CertificateAuthority::new("CoreVPN CA", "CoreVPN", 365).unwrap();
        let cert = ca.issue_client_certificate("alice", None, 30).unwrap();
        let id = CertificateIdentity::from_der(&pem_der(&cert.cert_pem, "c").unwrap()).unwrap();
        assert_eq!(id.common_name.as_deref(), Some("alice"));
        assert_eq!(id.revocation_generation, 0);

        for generation in [1, 0x80, MAX_GENERATION] {
            let cert = ca
                .issue_client_certificate_for_generation("alice", None, 30, generation)
                .unwrap();
            let id = CertificateIdentity::from_der(&pem_der(&cert.cert_pem, "c").unwrap()).unwrap();
            assert_eq!(id.revocation_generation, generation);
        }

        assert!(
            ca.issue_client_certificate_for_generation("alice", None, 30, MAX_GENERATION + 1)
                .is_err()
        );

        // Server certificates (default 20-byte serials) carry no generation
        let server = ca
            .issue_server_certificate("vpn.example.com", &[], &[], 30)
            .unwrap();
        let id = CertificateIdentity::from_der(&pem_der(&server.cert_pem, "s").unwrap()).unwrap();
        assert_eq!(id.revocation_generation, 0);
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
    fn a_static_key_with_non_ascii_text_is_an_error_not_a_panic() {
        let mut text = format_static_key(&generate_static_key());
        // (inside the block: text around it is ignored)
        text = text.replacen(
            "-----BEGIN OpenVPN Static key V1-----\n",
            "-----BEGIN OpenVPN Static key V1-----\naé",
            1,
        );
        assert!(parse_static_key(&text).is_err());
        assert!(parse_static_key("aé").is_err());
    }

    #[test]
    fn only_a_whole_static_key_is_one() {
        let text = format_static_key(&generate_static_key());
        let commented = format!("#\n# 2048 bit OpenVPN static key\n#\n{text}\n# end\n");
        assert!(parse_static_key(&commented).is_ok());
        let hex = text
            .lines()
            .filter(|l| !l.starts_with('-'))
            .collect::<Vec<_>>()
            .join("\n");
        // (no armor at all, as older versions read it: the digits alone)
        assert_eq!(
            parse_static_key(&hex).unwrap(),
            parse_static_key(&text).unwrap(),
            "no markers"
        );
        assert!(
            parse_static_key(&format!("{hex}\na note")).is_err(),
            "bare, and more"
        );
        assert!(
            parse_static_key(&hex[..hex.len() - 2]).is_err(),
            "bare, too short"
        );
        // (text around the block is ignored, as OpenVPN ignores it: only
        // the parsed bytes are used)
        let noted = format!("a note\n{text}deadbeef\n");
        assert_eq!(
            parse_static_key(&noted).unwrap(),
            parse_static_key(&text).unwrap(),
            "text around the block"
        );
        assert!(parse_static_key("a note\n").is_err(), "no key at all");
        assert!(parse_static_key("").is_err(), "nothing");
        // (a comment line inside the block: skipped, as before)
        let inner = text.replacen(
            "-----BEGIN OpenVPN Static key V1-----\n",
            "-----BEGIN OpenVPN Static key V1-----\n# rotated 2025\n",
            1,
        );
        assert_ne!(inner, text);
        assert_eq!(
            parse_static_key(&inner).unwrap(),
            parse_static_key(&text).unwrap()
        );
        let unended = text.replacen("-----END OpenVPN Static key V1-----", "", 1);
        assert!(parse_static_key(&unended).is_err(), "no END");
        let longer = text.replacen("-----END", "00\n-----END", 1);
        assert!(parse_static_key(&longer).is_err(), "more than 256 bytes");
        let odd = text.replacen("-----END", "0\n-----END", 1);
        assert!(parse_static_key(&odd).is_err(), "half a byte");
        let hex_line = text
            .lines()
            .find(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_hexdigit()))
            .unwrap();
        let signed = text.replacen(hex_line, &format!("+f{}", &hex_line[2..]), 1);
        assert!(parse_static_key(&signed).is_err(), "a sign is no hex");
        // (hex wrapped at an odd width, or with blanks between digits, as
        // OpenVPN reads it)
        let digits: String = text
            .lines()
            .filter(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_hexdigit()))
            .collect::<Vec<_>>()
            .concat();
        let wrapped: Vec<String> = digits
            .as_bytes()
            .chunks(31)
            .map(|c| {
                c.iter()
                    .map(|&b| format!("{} ", b as char))
                    .collect::<String>()
            })
            .collect();
        let rewrapped = format!(
            "-----BEGIN OpenVPN Static key V1-----\n{}\n-----END OpenVPN Static key V1-----\n",
            wrapped.join("\n")
        );
        assert_eq!(
            parse_static_key(&rewrapped).unwrap(),
            parse_static_key(&text).unwrap(),
            "hex across lines and blanks"
        );
    }

    #[test]
    fn test_static_key_roundtrip() {
        let key = generate_static_key();
        let formatted = format_static_key(&key);
        let parsed = parse_static_key(&formatted).unwrap();
        assert_eq!(key, parsed);
    }

    #[test]
    fn a_ca_certificate_starting_later_is_said_not_yet_valid() {
        let key_pair = KeyPair::generate_for(ISSUANCE_ALGORITHM).unwrap();
        let mut params = CertificateParams::new(vec![]).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let now = SystemTime::now();
        params.not_before = (now + days(1)).into();
        params.not_after = (now + days(30)).into();
        let pem = params.self_signed(&key_pair).unwrap().pem();
        let e = check_ca_certificate(&pem).unwrap_err();
        assert!(is_not_yet_valid(&e), "{e}");
        let ca = CertificateAuthority::new("CA", "Org", 30).unwrap();
        assert!(!is_not_yet_valid(&CryptoError::CertificateError(
            "Certificate expired".into()
        )));
        assert!(check_ca_certificate(ca.certificate_pem()).is_ok());
    }
}

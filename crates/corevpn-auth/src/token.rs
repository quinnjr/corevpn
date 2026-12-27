//! Token Management and Validation

use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tracing::{debug, warn};

use crate::{AuthError, Result};

/// OAuth2/OIDC Token Set
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenSet {
    /// Access token
    pub access_token: String,
    /// Refresh token (optional)
    pub refresh_token: Option<String>,
    /// ID token (for OIDC)
    pub id_token: Option<String>,
    /// Token expiration time
    pub expires_at: DateTime<Utc>,
    /// Token type (usually "Bearer")
    pub token_type: String,
    /// Granted scopes
    pub scopes: Vec<String>,
}

impl TokenSet {
    /// Check if access token is expired
    pub fn is_expired(&self) -> bool {
        Utc::now() > self.expires_at
    }

    /// Check if access token will expire within given duration
    pub fn expires_within(&self, duration: chrono::Duration) -> bool {
        Utc::now() + duration > self.expires_at
    }

    /// Get remaining lifetime
    pub fn remaining_lifetime(&self) -> chrono::Duration {
        self.expires_at - Utc::now()
    }
}

/// Claims extracted from ID token
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdTokenClaims {
    /// Issuer
    pub iss: String,
    /// Subject (user ID)
    pub sub: String,
    /// Audience
    pub aud: StringOrArray,
    /// Expiration time
    pub exp: i64,
    /// Issued at time
    pub iat: i64,
    /// Nonce
    #[serde(default)]
    pub nonce: Option<String>,
    /// Email
    #[serde(default)]
    pub email: Option<String>,
    /// Email verified
    #[serde(default)]
    pub email_verified: Option<bool>,
    /// Name
    #[serde(default)]
    pub name: Option<String>,
    /// Given name
    #[serde(default)]
    pub given_name: Option<String>,
    /// Family name
    #[serde(default)]
    pub family_name: Option<String>,
    /// Picture URL
    #[serde(default)]
    pub picture: Option<String>,
    /// Groups
    #[serde(default)]
    pub groups: Vec<String>,
    /// Additional claims
    #[serde(flatten)]
    pub additional: HashMap<String, serde_json::Value>,
}

/// String or array of strings (for audience claim)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StringOrArray {
    /// Single string
    String(String),
    /// Array of strings
    Array(Vec<String>),
}

impl StringOrArray {
    /// Check if contains a value
    pub fn contains(&self, value: &str) -> bool {
        match self {
            StringOrArray::String(s) => s == value,
            StringOrArray::Array(arr) => arr.iter().any(|s| s == value),
        }
    }
}

/// JWKS key set
#[derive(Debug, Clone, Deserialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

/// Individual JWK
// `alg` and `key_use` are deserialized from JWKS for completeness but not consulted yet.
#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
struct Jwk {
    /// Key ID
    kid: Option<String>,
    /// Key type (e.g., "RSA")
    kty: String,
    /// Algorithm (e.g., "RS256")
    alg: Option<String>,
    /// RSA modulus (base64url)
    n: Option<String>,
    /// RSA exponent (base64url)
    e: Option<String>,
    /// Key use (e.g., "sig")
    #[serde(rename = "use")]
    key_use: Option<String>,
}

impl Jwk {
    /// Convert to jsonwebtoken DecodingKey
    fn to_decoding_key(&self) -> std::result::Result<jsonwebtoken::DecodingKey, String> {
        match self.kty.as_str() {
            "RSA" => {
                let n = self.n.as_ref().ok_or("Missing 'n' in RSA key")?;
                let e = self.e.as_ref().ok_or("Missing 'e' in RSA key")?;
                jsonwebtoken::DecodingKey::from_rsa_components(n, e)
                    .map_err(|e| format!("Failed to create RSA key: {}", e))
            }
            _ => Err(format!("Unsupported key type: {}", self.kty)),
        }
    }
}

/// JWKS cache entry
#[derive(Clone)]
struct JwksCacheEntry {
    jwks: JwkSet,
    expires_at: SystemTime,
}

/// JWKS cache
struct JwksCache {
    entries: HashMap<String, JwksCacheEntry>,
    ttl: Duration,
}

impl JwksCache {
    fn new(ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
        }
    }

    fn get(&self, jwks_uri: &str) -> Option<JwkSet> {
        let entry = self.entries.get(jwks_uri)?;
        if SystemTime::now() < entry.expires_at {
            Some(entry.jwks.clone())
        } else {
            None
        }
    }

    fn insert(&mut self, jwks_uri: String, jwks: JwkSet) {
        let expires_at = SystemTime::now() + self.ttl;
        self.entries
            .insert(jwks_uri, JwksCacheEntry { jwks, expires_at });
    }

    fn clear_expired(&mut self) {
        let now = SystemTime::now();
        self.entries.retain(|_, entry| entry.expires_at > now);
    }
}

/// Token validator with JWKS support
pub struct TokenValidator {
    /// Expected issuer
    issuer: String,
    /// Expected audience (client ID)
    audience: String,
    /// Clock skew tolerance (in seconds)
    clock_skew: i64,
    /// JWKS URI for signature verification
    jwks_uri: Option<String>,
    /// HTTP client for fetching JWKS
    http_client: reqwest::Client,
    /// JWKS cache
    jwks_cache: Arc<RwLock<JwksCache>>,
}

impl TokenValidator {
    /// Create a new token validator
    pub fn new(issuer: &str, audience: &str) -> Self {
        Self {
            issuer: issuer.to_string(),
            audience: audience.to_string(),
            clock_skew: 60, // 1 minute tolerance
            jwks_uri: None,
            http_client: reqwest::Client::new(),
            jwks_cache: Arc::new(RwLock::new(JwksCache::new(Duration::from_secs(3600)))),
        }
    }

    /// Create a new token validator with JWKS URI for signature verification
    pub fn with_jwks_uri(issuer: &str, audience: &str, jwks_uri: &str) -> Self {
        Self {
            issuer: issuer.to_string(),
            audience: audience.to_string(),
            clock_skew: 60,
            jwks_uri: Some(jwks_uri.to_string()),
            http_client: reqwest::Client::new(),
            jwks_cache: Arc::new(RwLock::new(JwksCache::new(Duration::from_secs(3600)))),
        }
    }

    /// Set clock skew tolerance
    pub fn with_clock_skew(mut self, seconds: i64) -> Self {
        self.clock_skew = seconds;
        self
    }

    /// Validate ID token claims (without cryptographic verification)
    ///
    /// Note: For production, you should also verify the JWT signature
    /// using the provider's JWKS.
    pub fn validate_claims(
        &self,
        claims: &IdTokenClaims,
        expected_nonce: Option<&str>,
    ) -> Result<()> {
        // Check issuer
        if claims.iss != self.issuer {
            return Err(AuthError::TokenValidationFailed(format!(
                "invalid issuer: expected {}, got {}",
                self.issuer, claims.iss
            )));
        }

        // Check audience
        if !claims.aud.contains(&self.audience) {
            return Err(AuthError::TokenValidationFailed(
                "token audience mismatch".into(),
            ));
        }

        // Check expiration
        let now = Utc::now().timestamp();
        if claims.exp < now - self.clock_skew {
            return Err(AuthError::TokenExpired);
        }

        // Check issued at (not in the future)
        if claims.iat > now + self.clock_skew {
            return Err(AuthError::TokenValidationFailed(
                "token issued in the future".into(),
            ));
        }

        // Check nonce if provided
        if let Some(expected) = expected_nonce
            && claims.nonce.as_deref() != Some(expected)
        {
            return Err(AuthError::InvalidNonce);
        }

        Ok(())
    }

    /// Fetch and cache JWKS
    async fn fetch_jwks(&self, jwks_uri: &str) -> Result<JwkSet> {
        // Check cache first
        {
            let cache = self.jwks_cache.read();
            if let Some(jwks) = cache.get(jwks_uri) {
                debug!("JWKS cache hit for {}", jwks_uri);
                return Ok(jwks);
            }
        }

        // Fetch from network
        debug!("Fetching JWKS from {}", jwks_uri);
        let response = self
            .http_client
            .get(jwks_uri)
            .send()
            .await
            .map_err(|e| AuthError::HttpError(format!("Failed to fetch JWKS: {}", e)))?;

        if !response.status().is_success() {
            return Err(AuthError::HttpError(format!(
                "JWKS fetch failed with status: {}",
                response.status()
            )));
        }

        let jwks: JwkSet = response
            .json()
            .await
            .map_err(|e| AuthError::HttpError(format!("Failed to parse JWKS: {}", e)))?;

        // Cache the result
        {
            let mut cache = self.jwks_cache.write();
            cache.insert(jwks_uri.to_string(), jwks.clone());
            cache.clear_expired();
        }

        Ok(jwks)
    }

    /// Verify JWT signature using JWKS
    async fn verify_signature(&self, token: &str) -> Result<()> {
        let jwks_uri = self
            .jwks_uri
            .as_ref()
            .ok_or_else(|| AuthError::TokenValidationFailed("JWKS URI not configured".into()))?;

        // Decode header to get key ID
        let header = jsonwebtoken::decode_header(token)
            .map_err(|e| AuthError::TokenValidationFailed(format!("Invalid JWT header: {}", e)))?;

        let kid = header
            .kid
            .ok_or_else(|| AuthError::TokenValidationFailed("JWT missing key ID (kid)".into()))?;

        // Fetch JWKS
        let jwks = self.fetch_jwks(jwks_uri).await?;

        // Find the key by kid
        let jwk = jwks
            .keys
            .iter()
            .find(|k| k.kid.as_deref() == Some(&kid))
            .ok_or_else(|| {
                AuthError::TokenValidationFailed(format!("Key {} not found in JWKS", kid))
            })?;

        // Convert to decoding key
        let decoding_key = jwk
            .to_decoding_key()
            .map_err(AuthError::TokenValidationFailed)?;

        // Verify signature using jsonwebtoken
        let mut validation = jsonwebtoken::Validation::new(header.alg);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.audience]);
        validation.leeway = self.clock_skew as u64;

        let _decoded = jsonwebtoken::decode::<serde_json::Value>(token, &decoding_key, &validation)
            .map_err(|e| {
                AuthError::TokenValidationFailed(format!(
                    "JWT signature verification failed: {}",
                    e
                ))
            })?;

        Ok(())
    }

    /// Decode and verify JWT token with signature verification
    ///
    /// This method verifies the JWT signature using JWKS before trusting the claims.
    pub async fn decode_and_verify_jwt(&self, token: &str) -> Result<IdTokenClaims> {
        // Verify signature if JWKS URI is configured
        if self.jwks_uri.is_some() {
            self.verify_signature(token).await?;
        } else {
            warn!("JWT signature verification skipped - JWKS URI not configured");
        }

        // Decode claims
        self.decode_jwt_claims(token)
    }

    /// Decode JWT without verification (for extracting claims)
    ///
    /// NOTE: This does not verify the signature. Use decode_and_verify_jwt() for production.
    pub fn decode_jwt_claims(&self, token: &str) -> Result<IdTokenClaims> {
        use base64::Engine;

        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(AuthError::TokenValidationFailed(
                "invalid JWT format".into(),
            ));
        }

        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|e| AuthError::TokenValidationFailed(format!("base64 decode error: {}", e)))?;

        let claims: IdTokenClaims = serde_json::from_slice(&payload)?;

        Ok(claims)
    }
}

/// User information extracted from tokens
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    /// Subject (user ID from provider)
    pub sub: String,
    /// Email
    pub email: Option<String>,
    /// Email verified
    pub email_verified: bool,
    /// Display name
    pub name: Option<String>,
    /// Given name
    pub given_name: Option<String>,
    /// Family name
    pub family_name: Option<String>,
    /// Picture URL
    pub picture: Option<String>,
    /// Groups
    pub groups: Vec<String>,
    /// Provider type
    pub provider: String,
}

impl UserInfo {
    /// Extract from ID token claims
    pub fn from_claims(claims: &IdTokenClaims, provider: &str) -> Self {
        Self {
            sub: claims.sub.clone(),
            email: claims.email.clone(),
            email_verified: claims.email_verified.unwrap_or(false),
            name: claims.name.clone(),
            given_name: claims.given_name.clone(),
            family_name: claims.family_name.clone(),
            picture: claims.picture.clone(),
            groups: claims.groups.clone(),
            provider: provider.to_string(),
        }
    }

    /// Get email domain
    pub fn email_domain(&self) -> Option<&str> {
        self.email.as_ref().and_then(|e| e.split('@').nth(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair};

    #[test]
    fn test_token_expiration() {
        let token = TokenSet {
            access_token: "test".to_string(),
            refresh_token: None,
            id_token: None,
            expires_at: Utc::now() + chrono::Duration::hours(1),
            token_type: "Bearer".to_string(),
            scopes: vec![],
        };

        assert!(!token.is_expired());
        assert!(!token.expires_within(chrono::Duration::minutes(30)));
        assert!(token.expires_within(chrono::Duration::hours(2)));
    }

    #[test]
    fn test_string_or_array() {
        let single = StringOrArray::String("test".to_string());
        assert!(single.contains("test"));
        assert!(!single.contains("other"));

        let array = StringOrArray::Array(vec!["one".to_string(), "two".to_string()]);
        assert!(array.contains("one"));
        assert!(array.contains("two"));
        assert!(!array.contains("three"));
    }

    #[test]
    fn test_claim_validation() {
        let validator = TokenValidator::new("https://accounts.google.com", "client-id");

        let claims = IdTokenClaims {
            iss: "https://accounts.google.com".to_string(),
            sub: "user123".to_string(),
            aud: StringOrArray::String("client-id".to_string()),
            exp: Utc::now().timestamp() + 3600,
            iat: Utc::now().timestamp(),
            nonce: Some("test-nonce".to_string()),
            email: Some("user@example.com".to_string()),
            email_verified: Some(true),
            name: Some("Test User".to_string()),
            given_name: None,
            family_name: None,
            picture: None,
            groups: vec![],
            additional: HashMap::new(),
        };

        assert!(
            validator
                .validate_claims(&claims, Some("test-nonce"))
                .is_ok()
        );
        assert!(
            validator
                .validate_claims(&claims, Some("wrong-nonce"))
                .is_err()
        );
    }

    const JWKS_URI: &str = "https://idp.example.com/jwks.json";

    fn b64(bytes: impl AsRef<[u8]>) -> String {
        use base64::Engine;

        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    fn rsa_key() -> RsaKeyPair {
        RsaKeyPair::generate(KeySize::Rsa2048).unwrap()
    }

    fn id_token_claims() -> serde_json::Value {
        let now = Utc::now().timestamp();
        serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "user123",
            "aud": "client-id",
            "exp": now + 3600,
            "iat": now,
        })
    }

    /// Sign an RS256 token without jsonwebtoken, so the test does not check
    /// that crate against itself.
    fn rs256_token(key: &RsaKeyPair, claims: &serde_json::Value) -> String {
        let header = serde_json::json!({"alg": "RS256", "typ": "JWT", "kid": "key-1"});
        let message = format!("{}.{}", b64(header.to_string()), b64(claims.to_string()));
        let mut signature = vec![0; key.public_modulus_len()];
        key.sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            message.as_bytes(),
            &mut signature,
        )
        .unwrap();
        format!("{message}.{}", b64(signature))
    }

    /// A validator whose JWKS cache already holds `key`, so nothing is fetched.
    fn validator_trusting(key: &RsaKeyPair) -> TokenValidator {
        let public = key.public_key();
        let jwks: JwkSet = serde_json::from_value(serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "kid": "key-1",
                "alg": "RS256",
                "use": "sig",
                "n": b64(public.modulus().big_endian_without_leading_zero()),
                "e": b64(public.exponent().big_endian_without_leading_zero()),
            }]
        }))
        .unwrap();
        let validator =
            TokenValidator::with_jwks_uri("https://idp.example.com", "client-id", JWKS_URI);
        validator
            .jwks_cache
            .write()
            .insert(JWKS_URI.to_string(), jwks);
        validator
    }

    #[tokio::test]
    async fn accepts_a_token_signed_by_the_providers_key() {
        let key = rsa_key();
        let token = rs256_token(&key, &id_token_claims());

        let claims = validator_trusting(&key)
            .decode_and_verify_jwt(&token)
            .await
            .unwrap();

        assert_eq!(claims.sub, "user123");
    }

    #[tokio::test]
    async fn rejects_a_token_signed_by_another_key() {
        let token = rs256_token(&rsa_key(), &id_token_claims());

        let result = validator_trusting(&rsa_key())
            .decode_and_verify_jwt(&token)
            .await;

        assert!(matches!(result, Err(AuthError::TokenValidationFailed(_))));
    }

    #[tokio::test]
    async fn rejects_changed_claims() {
        let key = rsa_key();
        let token = rs256_token(&key, &id_token_claims());
        let mut claims = id_token_claims();
        claims["sub"] = "admin".into();
        let parts: Vec<&str> = token.split('.').collect();
        let forged = format!("{}.{}.{}", parts[0], b64(claims.to_string()), parts[2]);

        let result = validator_trusting(&key)
            .decode_and_verify_jwt(&forged)
            .await;

        assert!(matches!(result, Err(AuthError::TokenValidationFailed(_))));
    }

    #[tokio::test]
    async fn rejects_signed_tokens_with_wrong_claims() {
        let key = rsa_key();
        let validator = validator_trusting(&key);
        for (name, value) in [
            ("iss", serde_json::json!("https://evil.example.com")),
            ("aud", serde_json::json!("other-client")),
            ("exp", serde_json::json!(Utc::now().timestamp() - 3600)),
            // Claims of the wrong type must fail, not skip their check.
            ("iss", serde_json::json!(1234)),
            ("aud", serde_json::json!(1234)),
            ("exp", serde_json::json!("never")),
        ] {
            let mut claims = id_token_claims();
            claims[name] = value.clone();

            let result = validator
                .decode_and_verify_jwt(&rs256_token(&key, &claims))
                .await;

            assert!(
                matches!(result, Err(AuthError::TokenValidationFailed(_))),
                "{name} = {value} gave {result:?}"
            );
        }
    }
}

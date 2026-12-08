//! CSRF Protection
//!
//! Generates and validates CSRF tokens for POST requests.

use rand::Rng;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

/// CSRF token store with expiration
struct CsrfStore {
    /// Valid tokens per session: several, since every rendered form gets
    /// one and an open page (e.g. another tab) must keep working
    tokens: HashMap<String, Vec<(String, Instant)>>,
}

/// Most valid tokens kept per session (the oldest are dropped)
const TOKENS_PER_SESSION: usize = 32;

impl CsrfStore {
    fn generate_token(&mut self, session_id: &str) -> String {
        // Generate random token
        let token: String = rand::thread_rng()
            .sample_iter(&rand::distributions::Alphanumeric)
            .take(32)
            .map(char::from)
            .collect();

        // Store with expiration (1 hour)
        let tokens = self.tokens.entry(session_id.to_string()).or_default();
        tokens.push((token.clone(), Instant::now() + Duration::from_secs(3600)));
        if tokens.len() > TOKENS_PER_SESSION {
            tokens.remove(0);
        }

        // Cleanup expired tokens
        self.cleanup_expired();

        token
    }

    fn validate_token(&mut self, session_id: &str, token: &str) -> bool {
        self.cleanup_expired();

        let Some(tokens) = self.tokens.get(session_id) else {
            return false;
        };
        // Constant-time comparison against every valid token
        use subtle::ConstantTimeEq;
        tokens.iter().fold(false, |found, (stored, _)| {
            found | bool::from(stored.as_bytes().ct_eq(token.as_bytes()))
        })
    }

    fn cleanup_expired(&mut self) {
        let now = Instant::now();
        for tokens in self.tokens.values_mut() {
            tokens.retain(|(_, expires_at)| *expires_at > now);
        }
        self.tokens.retain(|_, tokens| !tokens.is_empty());
    }
}

/// Global CSRF store
static CSRF_STORE: LazyLock<Mutex<CsrfStore>> = LazyLock::new(|| {
    Mutex::new(CsrfStore {
        tokens: HashMap::new(),
    })
});

/// Generate a CSRF token for a session
pub fn generate_token(session_id: &str) -> String {
    CSRF_STORE.lock().unwrap().generate_token(session_id)
}

/// Validate a CSRF token
pub fn validate_token(session_id: &str, token: &str) -> bool {
    CSRF_STORE.lock().unwrap().validate_token(session_id, token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_open_form_stays_valid_after_other_pages_render() {
        let mut store = CsrfStore {
            tokens: HashMap::new(),
        };
        let clients_page = store.generate_token("default");
        let sessions_page = store.generate_token("default");
        assert!(store.validate_token("default", &clients_page));
        assert!(store.validate_token("default", &sessions_page));
        assert!(!store.validate_token("default", "forged"));
        assert!(!store.validate_token("other", &clients_page));

        for _ in 0..TOKENS_PER_SESSION {
            store.generate_token("default");
        }
        assert!(
            !store.validate_token("default", &clients_page),
            "oldest dropped"
        );
    }
}

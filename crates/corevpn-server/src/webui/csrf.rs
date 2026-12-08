//! CSRF Protection
//!
//! Generates and validates CSRF tokens for POST requests.

use axum::{extract::Request, http::header, middleware::Next, response::Response};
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

/// The session cookie's name: one random id per browser, which its forms'
/// tokens are kept under, so a token is good only in the browser it was
/// rendered for
pub const SESSION_COOKIE: &str = "corevpn_session";

/// A browser's session id (see [`SESSION_COOKIE`]), put in each signed-in
/// request by [`session_middleware`]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionId(pub String);

/// The session id a request's `Cookie` headers carry, if one is well formed
/// (32 ASCII letters and digits, as made here)
fn session_from_cookies<'a>(cookies: impl Iterator<Item = &'a str>) -> Option<String> {
    cookies
        .flat_map(|header| header.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == SESSION_COOKIE)
        .map(|(_, value)| value.trim())
        .filter(|value| value.len() == 32 && value.bytes().all(|b| b.is_ascii_alphanumeric()))
        .map(str::to_string)
}

/// A new random session id
fn new_session_id() -> String {
    rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(32)
        .map(char::from)
        .collect()
}

/// Gives each request its browser's session (see [`SessionId`]), from its
/// cookie, or a new one, set on the response (HttpOnly; SameSite=Lax:
/// never sent with another site's POST, yet kept when a link from
/// elsewhere opens the web UI, so its open forms stay good)
pub async fn session_middleware(mut request: Request, next: Next) -> Response {
    let cookies = request
        .headers()
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok());
    let (id, new) = match session_from_cookies(cookies) {
        Some(id) => (id, false),
        None => (new_session_id(), true),
    };
    request.extensions_mut().insert(SessionId(id.clone()));
    let mut response = next.run(request).await;
    if new {
        if let Ok(value) = header::HeaderValue::from_str(&format!(
            "{SESSION_COOKIE}={id}; Path=/; HttpOnly; SameSite=Lax"
        )) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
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
    fn a_session_is_read_only_from_its_own_well_formed_cookie() {
        let id = "a".repeat(32);
        let header = format!("theme=dark; {SESSION_COOKIE}={id}; other=1");
        assert_eq!(
            session_from_cookies([header.as_str()].into_iter()),
            Some(id.clone())
        );
        // (in a second Cookie header too)
        let second = format!("{SESSION_COOKIE}={id}");
        assert_eq!(
            session_from_cookies(["theme=dark", second.as_str()].into_iter()),
            Some(id)
        );
        // (none, another's name, or not one made here: none)
        assert_eq!(session_from_cookies(std::iter::empty()), None);
        assert_eq!(
            session_from_cookies(["x_corevpn_session=aaaa"].into_iter()),
            None
        );
        let short = format!("{SESSION_COOKIE}=abc");
        assert_eq!(session_from_cookies([short.as_str()].into_iter()), None);
        let odd = format!("{SESSION_COOKIE}={}", "a;".repeat(16));
        assert_eq!(session_from_cookies([odd.as_str()].into_iter()), None);
        let new = new_session_id();
        assert_ne!(new, new_session_id());
        let made = format!("{SESSION_COOKIE}={new}");
        assert_eq!(session_from_cookies([made.as_str()].into_iter()), Some(new));
    }

    #[tokio::test]
    async fn each_browser_gets_its_own_session_and_keeps_it() {
        use tower::ServiceExt as _;
        let router = axum::Router::new()
            .route(
                "/",
                axum::routing::get(
                    |axum::Extension(s): axum::Extension<SessionId>| async move { s.0 },
                ),
            )
            .layer(axum::middleware::from_fn(session_middleware));
        let get = |cookie: Option<&str>| {
            let mut request = axum::http::Request::builder().uri("/");
            if let Some(cookie) = cookie {
                request = request.header(header::COOKIE, cookie);
            }
            request.body(axum::body::Body::empty()).unwrap()
        };
        // (none yet: a new one, set HttpOnly and SameSite=Lax)
        let first = router.clone().oneshot(get(None)).await.unwrap();
        let set = first
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            set.contains("HttpOnly") && set.contains("SameSite=Lax"),
            "{set}"
        );
        let body = axum::body::to_bytes(first.into_body(), 1024).await.unwrap();
        let id = String::from_utf8(body.to_vec()).unwrap();
        assert!(set.starts_with(&format!("{SESSION_COOKIE}={id};")), "{set}");
        // (sent back: the same one, never set again)
        let cookie = format!("{SESSION_COOKIE}={id}");
        let again = router.clone().oneshot(get(Some(&cookie))).await.unwrap();
        assert!(again.headers().get(header::SET_COOKIE).is_none());
        let body = axum::body::to_bytes(again.into_body(), 1024).await.unwrap();
        assert_eq!(body, id.as_bytes());
        // (another browser: another session)
        let other = router.oneshot(get(None)).await.unwrap();
        let body = axum::body::to_bytes(other.into_body(), 1024).await.unwrap();
        assert_ne!(body, id.as_bytes());
    }

    #[test]
    fn a_token_is_good_only_in_its_own_session() {
        let mine = new_session_id();
        let token = generate_token(&mine);
        assert!(validate_token(&mine, &token));
        assert!(!validate_token(&new_session_id(), &token));
        assert!(!validate_token("default", &token));
    }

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

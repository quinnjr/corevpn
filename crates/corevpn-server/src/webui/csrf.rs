//! CSRF Protection
//!
//! Generates and validates CSRF tokens for POST requests.

use axum::{extract::Request, http::header, middleware::Next, response::Response};
use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::Sha256;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How long a form's token stays good
const TOKEN_LIFETIME: Duration = Duration::from_secs(3600);

/// The key tokens are signed with: a token is its session's, signed, with
/// when it expires, so none is ever stored (no store to fill, nor any open
/// form dropped from one). Derived from the admin password, which every
/// web UI replica shares, so a form one renders posts to another (e.g.
/// behind a Kubernetes Service); one who knows the password signs in
/// anyway, and a token is still bound to its browser's session cookie,
/// which no other site can read. The derivation is Argon2id, as a password
/// hash, so a leaked cookie and token are as slow to guess the password
/// from as one, salted with the deployment (its CA certificate), so no
/// table made once serves for every install
static TOKEN_KEY: OnceLock<[u8; 32]> = OnceLock::new();

/// Derives the token key now (a moment's work), for the deployment whose
/// CA certificate is `deployment` (every replica's alike), rather than in
/// the first page that needs it
pub fn prepare_token_key(deployment: &[u8]) {
    TOKEN_KEY.get_or_init(|| {
        token_key_from(
            super::auth::get_admin_password().as_deref(),
            deployment,
            &token_key_params(),
        )
    });
}

/// The token key (unprepared, e.g. in a test: for no deployment)
fn token_key() -> &'static [u8; 32] {
    prepare_token_key(b"");
    TOKEN_KEY.get().expect("prepared above")
}

/// The token key's Argon2id salt for the deployment whose CA certificate
/// is `deployment`
fn token_key_salt(deployment: &[u8]) -> Vec<u8> {
    let mut salt = b"corevpn web UI CSRF token key v2\0".to_vec();
    salt.extend_from_slice(&<Sha256 as sha2::Digest>::digest(deployment));
    salt
}

/// The token key's Argon2id cost: OWASP's for password storage (19 MiB,
/// two passes, one lane)
fn token_key_params() -> argon2::Params {
    argon2::Params::new(19 * 1024, 2, 1, Some(32)).expect("valid Argon2 parameters")
}

/// The token key for admin password `password` in the deployment whose CA
/// certificate is `deployment`, at cost `params`; random (this process's
/// alone) with none, as the web UI then serves no form anyway
fn token_key_from(password: Option<&str>, deployment: &[u8], params: &argon2::Params) -> [u8; 32] {
    match password {
        Some(password) if !password.is_empty() => {
            let argon = argon2::Argon2::new(
                argon2::Algorithm::Argon2id,
                argon2::Version::V0x13,
                params.clone(),
            );
            let mut key = [0u8; 32];
            argon
                .hash_password_into(password.as_bytes(), &token_key_salt(deployment), &mut key)
                .expect("Argon2 takes this password, salt and length");
            key
        }
        _ => rand::thread_rng().r#gen(),
    }
}

/// The signature of a token for `session_id`, expiring at `expires` (Unix
/// seconds), with `nonce`
fn token_mac(key: &[u8], session_id: &str, expires: u64, nonce: &str) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(session_id.as_bytes());
    mac.update(b"\0");
    mac.update(expires.to_string().as_bytes());
    mac.update(b"\0");
    mac.update(nonce.as_bytes());
    mac
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A token for `session_id` under `key`, good until `now` plus its lifetime:
/// `EXPIRES.NONCE.SIGNATURE`
fn token_for(key: &[u8], session_id: &str, now: u64) -> String {
    let expires = now + TOKEN_LIFETIME.as_secs();
    let nonce: String = rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(16)
        .map(char::from)
        .collect();
    let signature: String = token_mac(key, session_id, expires, &nonce)
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{expires}.{nonce}.{signature}")
}

/// Whether `token` was made under `key` for `session_id` and is good at `now`
/// (signature checked in constant time)
fn token_valid(key: &[u8], session_id: &str, token: &str, now: u64) -> bool {
    let mut parts = token.splitn(3, '.');
    let (Some(expires), Some(nonce), Some(signature)) = (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Ok(expires) = expires.parse::<u64>() else {
        return false;
    };
    if expires <= now || signature.len() != 64 || !signature.is_ascii() {
        return false;
    }
    let bytes: Option<Vec<u8>> = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&signature[i..i + 2], 16).ok())
        .collect();
    let Some(bytes) = bytes else {
        return false;
    };
    token_mac(key, session_id, expires, nonce)
        .verify_slice(&bytes)
        .is_ok()
}

/// The session cookie's name: one random id per browser, which its forms'
/// tokens are signed for, so a token is good only in the browser it was
/// rendered for
pub const SESSION_COOKIE: &str = "corevpn_session";

/// Its name behind HTTPS, where it is Secure: never the plain one, which a
/// browser could then neither send nor replace over plain HTTP to the same
/// host, so reaching the web UI both ways never shuts either out
pub const SECURE_SESSION_COOKIE: &str = "__Secure-corevpn_session";

/// A browser's session id (see [`SESSION_COOKIE`]), put in each signed-in
/// request by [`session_middleware`]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionId(pub String);

/// The session id a request's `Cookie` headers carry under `name`, if one
/// is well formed (32 ASCII letters and digits, as made here)
fn session_from_cookies<'a>(name: &str, cookies: impl Iterator<Item = &'a str>) -> Option<String> {
    cookies
        .flat_map(|header| header.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(n, _)| *n == name)
        .map(|(_, value)| value.trim())
        // (the first well-formed one: another app on this host, whose
        // cookies a browser sends here too, may set one of this name first)
        .find(|value| value.len() == 32 && value.bytes().all(|b| b.is_ascii_alphanumeric()))
        .map(str::to_string)
}

/// When the session cookie is Secure (`web --secure-cookie`, or
/// COREVPN_WEB_SECURE_COOKIE)
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum SecureCookie {
    /// When a TLS proxy in front says the request came over HTTPS
    Auto,
    /// Always (the web UI reached over HTTPS only)
    Always,
    /// Never (e.g. behind a proxy that passes on a client's own
    /// X-Forwarded-Proto: a false `https` there would make the cookie one
    /// a browser on plain HTTP drops, every form then failing)
    Never,
}

/// This web UI's [`SecureCookie`], set once as it starts (default: auto)
static SECURE_COOKIE: std::sync::OnceLock<SecureCookie> = std::sync::OnceLock::new();

/// Sets this web UI's [`SecureCookie`] (the first call wins)
pub fn set_secure_cookie(mode: SecureCookie) {
    let _ = SECURE_COOKIE.set(mode);
}

/// Whether a request's session cookie is Secure under `mode`
fn cookie_secure(mode: SecureCookie, headers: &header::HeaderMap) -> bool {
    match mode {
        SecureCookie::Auto => reached_over_https(headers),
        SecureCookie::Always => true,
        SecureCookie::Never => false,
    }
}

/// Whether a request reached the web UI over HTTPS, as a TLS proxy in
/// front of it says (`X-Forwarded-Proto` or `Forwarded`'s `proto`, its
/// first hop): then the session cookie is Secure, never sent over plain
/// HTTP to the same host. (A proxy that passes on a client's own header
/// is told apart by none of this: `--secure-cookie never` there.)
fn reached_over_https(headers: &header::HeaderMap) -> bool {
    let first = |v: &header::HeaderValue| {
        v.to_str()
            .ok()
            .and_then(|s| s.split(',').next())
            .map(|s| s.trim().to_ascii_lowercase())
    };
    let forwarded_proto = headers
        .get("x-forwarded-proto")
        .and_then(first)
        .is_some_and(|p| p == "https");
    let forwarded = headers
        .get(header::FORWARDED)
        .and_then(first)
        .is_some_and(|hop| {
            hop.split(';')
                .filter_map(|pair| pair.trim().split_once('='))
                .any(|(k, v)| k == "proto" && v.trim_matches('"') == "https")
        });
    forwarded_proto || forwarded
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
/// elsewhere opens the web UI, so its open forms stay good). Pages opened
/// at once before a browser has one each get their own, of which the
/// browser keeps the last: another's forms then say they expired, and a
/// reload makes them good
pub async fn session_middleware(mut request: Request, next: Next) -> Response {
    let secure = cookie_secure(
        SECURE_COOKIE.get().copied().unwrap_or(SecureCookie::Auto),
        request.headers(),
    );
    let name = if secure {
        SECURE_SESSION_COOKIE
    } else {
        SESSION_COOKIE
    };
    let cookies = request
        .headers()
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok());
    let (id, new) = match session_from_cookies(name, cookies) {
        Some(id) => (id, false),
        None => (new_session_id(), true),
    };
    // (a new one is set only from a page's GET: a POST without the cookie,
    // e.g. another site's form, which SameSite=Lax keeps it from, must
    // never replace the browser's, expiring its open forms)
    let new = new
        && matches!(
            *request.method(),
            axum::http::Method::GET | axum::http::Method::HEAD
        );
    request.extensions_mut().insert(SessionId(id.clone()));
    let mut response = next.run(request).await;
    if new {
        let secure = if secure { "; Secure" } else { "" };
        if let Ok(value) = header::HeaderValue::from_str(&format!(
            "{name}={id}; Path=/; HttpOnly; SameSite=Lax{secure}"
        )) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}

/// A CSRF token for a session's form
pub fn generate_token(session_id: &str) -> String {
    token_for(token_key(), session_id, unix_now())
}

/// Whether `token` is one made for this session's form, and still good
pub fn validate_token(session_id: &str, token: &str) -> bool {
    token_valid(token_key(), session_id, token, unix_now())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_is_read_only_from_its_own_well_formed_cookie() {
        let id = "a".repeat(32);
        let header = format!("theme=dark; {SESSION_COOKIE}={id}; other=1");
        assert_eq!(
            session_from_cookies(SESSION_COOKIE, [header.as_str()].into_iter()),
            Some(id.clone())
        );
        // (in a second Cookie header too)
        let second = format!("{SESSION_COOKIE}={id}");
        assert_eq!(
            session_from_cookies(SESSION_COOKIE, ["theme=dark", second.as_str()].into_iter()),
            Some(id)
        );
        // (none, another's name, or not one made here: none)
        assert_eq!(
            session_from_cookies(SESSION_COOKIE, std::iter::empty()),
            None
        );
        assert_eq!(
            session_from_cookies(SESSION_COOKIE, ["x_corevpn_session=aaaa"].into_iter()),
            None
        );
        let short = format!("{SESSION_COOKIE}=abc");
        assert_eq!(
            session_from_cookies(SESSION_COOKIE, [short.as_str()].into_iter()),
            None
        );
        let odd = format!("{SESSION_COOKIE}={}", "a;".repeat(16));
        assert_eq!(
            session_from_cookies(SESSION_COOKIE, [odd.as_str()].into_iter()),
            None
        );
        let new = new_session_id();
        assert_ne!(new, new_session_id());
        let made = format!("{SESSION_COOKIE}={new}");
        assert_eq!(
            session_from_cookies(SESSION_COOKIE, [made.as_str()].into_iter()),
            Some(new)
        );
    }

    #[tokio::test]
    async fn each_browser_gets_its_own_session_and_keeps_it() {
        use tower::ServiceExt as _;
        let router = axum::Router::new()
            .route(
                "/",
                axum::routing::get(
                    |axum::Extension(s): axum::Extension<SessionId>| async move { s.0 },
                )
                .post(|| async { "posted" }),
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
        // (a POST without one, e.g. another site's form: none set, never
        // replacing the browser's)
        let post = axum::http::Request::builder()
            .method("POST")
            .uri("/")
            .body(axum::body::Body::empty())
            .unwrap();
        let posted = router.clone().oneshot(post).await.unwrap();
        assert!(posted.headers().get(header::SET_COOKIE).is_none());
        // (sent back: the same one, never set again)
        let cookie = format!("{SESSION_COOKIE}={id}");
        let again = router.clone().oneshot(get(Some(&cookie))).await.unwrap();
        assert!(again.headers().get(header::SET_COOKIE).is_none());
        let body = axum::body::to_bytes(again.into_body(), 1024).await.unwrap();
        assert_eq!(body, id.as_bytes());
        // (behind a TLS proxy: Secure too)
        let mut over_tls = get(None);
        over_tls.headers_mut().insert(
            "x-forwarded-proto",
            header::HeaderValue::from_static("https"),
        );
        let secured = router.clone().oneshot(over_tls).await.unwrap();
        let set = secured
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(set.ends_with("; Secure"), "{set}");
        assert!(
            set.starts_with(&format!("{SECURE_SESSION_COOKIE}=")),
            "{set}"
        );
        let plain = router.clone().oneshot(get(None)).await.unwrap();
        let set = plain
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(!set.contains("Secure"), "{set}");
        // (another browser: another session)
        let other = router.oneshot(get(None)).await.unwrap();
        let body = axum::body::to_bytes(other.into_body(), 1024).await.unwrap();
        assert_ne!(body, id.as_bytes());
    }

    #[test]
    fn the_session_cookie_is_secure_behind_https() {
        let with = |name: &'static str, value: &'static str| {
            let mut headers = header::HeaderMap::new();
            headers.insert(name, header::HeaderValue::from_static(value));
            reached_over_https(&headers)
        };
        assert!(!reached_over_https(&header::HeaderMap::new()));
        assert!(with("x-forwarded-proto", "https"));
        assert!(with("x-forwarded-proto", "HTTPS, http"));
        assert!(!with("x-forwarded-proto", "http"));
        assert!(!with("x-forwarded-proto", "http, https"));
        assert!(with(
            "forwarded",
            "for=192.0.2.1;proto=https;by=203.0.113.5"
        ));
        assert!(with("forwarded", "proto=\"https\""));
        assert!(!with("forwarded", "proto=http, proto=https"));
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
    fn a_token_is_signed_for_its_session_and_expires() {
        let key = [7u8; 32];
        let now = 1_000_000;
        let clients_page = token_for(&key, "mine", now);
        let sessions_page = token_for(&key, "mine", now);
        // (every open form stays good, however many render: none stored)
        assert_ne!(clients_page, sessions_page);
        for _ in 0..1000 {
            token_for(&key, "mine", now);
        }
        assert!(token_valid(&key, "mine", &clients_page, now));
        assert!(token_valid(&key, "mine", &sessions_page, now + 3599));
        // (expired, another session, another key, or changed: refused)
        assert!(!token_valid(&key, "mine", &clients_page, now + 3600));
        assert!(!token_valid(&key, "other", &clients_page, now));
        assert!(!token_valid(&[8u8; 32], "mine", &clients_page, now));
        let (expires, rest) = clients_page.split_once('.').unwrap();
        let later = format!("{}.{rest}", expires.parse::<u64>().unwrap() + 3600);
        assert!(!token_valid(&key, "mine", &later, now + 3700));
        let mut flipped = clients_page.clone();
        let last = flipped.pop().unwrap();
        flipped.push(if last == '0' { '1' } else { '0' });
        assert!(!token_valid(&key, "mine", &flipped, now));
        for junk in [
            "",
            "forged",
            "1.2",
            "x.y.z",
            "99999999999.n.é",
            &"9.n.".repeat(30),
        ] {
            assert!(!token_valid(&key, "mine", junk, now), "{junk}");
        }
    }

    #[test]
    fn every_replica_signs_with_one_key_from_the_password() {
        // (cheap parameters: the derivation, not its cost, is tested)
        let params = argon2::Params::new(8, 1, 1, Some(32)).unwrap();
        let token_key_from = |password| token_key_from(password, b"CA cert", &params);
        let a = token_key_from(Some("Zk3+q0r1/aB9xYw="));
        let b = token_key_from(Some("Zk3+q0r1/aB9xYw="));
        assert_eq!(a, b);
        assert_ne!(a, token_key_from(Some("another password")));
        // (Argon2id, never a fast hash of the password)
        let mut argon2id = [0u8; 32];
        argon2::Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            params.clone(),
        )
        .hash_password_into(
            b"Zk3+q0r1/aB9xYw=",
            &token_key_salt(b"CA cert"),
            &mut argon2id,
        )
        .unwrap();
        assert_eq!(a, argon2id);
        // (salted with the deployment: another's key differs)
        assert_ne!(
            a,
            super::token_key_from(Some("Zk3+q0r1/aB9xYw="), b"another CA", &params)
        );
        assert_eq!(token_key_params().m_cost(), 19 * 1024);
        assert_eq!(token_key_params().t_cost(), 2);
        // (a token one replica made is good on another)
        let token = token_for(&a, "mine", 1_000);
        assert!(token_valid(&b, "mine", &token, 1_000));
        // (none: this process's own, random)
        assert_ne!(token_key_from(None), token_key_from(None));
        assert_ne!(token_key_from(Some("")), token_key_from(Some("")));
    }

    #[test]
    fn another_apps_cookie_of_this_name_never_hides_ours() {
        let ours = "A".repeat(32);
        let header = format!("corevpn_session=abc; corevpn_session={ours}");
        assert_eq!(
            session_from_cookies("corevpn_session", std::iter::once(header.as_str())),
            Some(ours.clone())
        );
        let header = "corevpn_session=bad; other=1";
        assert_eq!(
            session_from_cookies("corevpn_session", std::iter::once(header)),
            None
        );
    }

    #[test]
    fn the_cookie_is_secure_as_configured() {
        let mut https = header::HeaderMap::new();
        https.insert(
            "x-forwarded-proto",
            header::HeaderValue::from_static("https"),
        );
        let plain = header::HeaderMap::new();
        assert!(cookie_secure(SecureCookie::Auto, &https));
        assert!(!cookie_secure(SecureCookie::Auto, &plain));
        assert!(cookie_secure(SecureCookie::Always, &plain));
        assert!(!cookie_secure(SecureCookie::Never, &https));
    }

    #[test]
    fn each_scheme_has_its_own_cookie() {
        let id = "b".repeat(32);
        let plain = format!("{SESSION_COOKIE}={id}");
        let secure = format!("{SECURE_SESSION_COOKIE}={id}");
        assert_eq!(
            session_from_cookies(SECURE_SESSION_COOKIE, [plain.as_str()].into_iter()),
            None
        );
        assert_eq!(
            session_from_cookies(SECURE_SESSION_COOKIE, [secure.as_str()].into_iter()),
            Some(id.clone())
        );
        assert_eq!(
            session_from_cookies(SESSION_COOKIE, [secure.as_str()].into_iter()),
            None
        );
    }
}

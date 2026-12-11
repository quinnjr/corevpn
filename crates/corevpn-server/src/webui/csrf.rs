//! CSRF Protection
//!
//! Generates and validates CSRF tokens for POST requests.

use axum::{extract::Request, http::header, middleware::Next, response::Response};
use hmac::{Hmac, KeyInit, Mac};
use rand::Rng;
use sha2::Sha256;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How long a form's token stays good
pub(crate) const TOKEN_LIFETIME: Duration = Duration::from_secs(3600);

/// The key tokens are signed with. A token is its session's, signed, with
/// when it expires, so none is ever stored (no store to fill, nor any open
/// form dropped from one).
///
/// Every web UI replica derives the same one, so a form one renders posts
/// to another (e.g. behind a Kubernetes Service); a token is still bound
/// to its browser's session cookie, which no other site can read. It is
/// derived from [`TOKEN_SECRET_ENV`], a random secret the replicas share
/// (the Helm chart makes one), where set: then nothing a response holds
/// tests a guess at the admin password.
///
/// Else it is derived from the admin password. The derivation is then
/// Argon2id, as a password hash, so a leaked session id and token are as
/// slow to guess the password from as one; both are in responses (the
/// Set-Cookie header, a form's hidden field), so a captured response, e.g.
/// a proxy's log of them or a copy of a browser's cache, tests guesses:
/// set the secret, or a password too long to guess. Its salt is the
/// deployment's public host, the random `web_ui_salt` setup writes to its
/// config, and its CA certificate, which every replica reads alike (see
/// [`deployment_of`]): no table made for one install serves another, even
/// on the same host, nor one whose config predates the salt (its own CA,
/// made with its own key, sets it apart). Changing any of them, or the
/// password, expires every open form (with the secret set, only changing
/// it does); replicas started on either side of a CA change refuse each
/// other's forms until all restart, as that change reissues every client
/// anyway.
///
static TOKEN_KEY: OnceLock<[u8; 32]> = OnceLock::new();

/// Derives the token key now, as the web UI starts (a moment's work,
/// never in a request), for the deployment `deployment` names (its public
/// host, every replica's alike); once only (a second call is said, and
/// changes nothing)
pub fn prepare_token_key(deployment: &[u8]) {
    let mut derived = false;
    TOKEN_KEY.get_or_init(|| {
        derived = true;
        match token_secret() {
            Some(secret) => token_key_from_secret(&secret),
            None => token_key_from(
                super::auth::get_admin_password().as_deref(),
                deployment,
                &token_key_params(),
            ),
        }
    });
    if !derived {
        tracing::warn!("The CSRF token key was already set; it is kept as it was");
    }
}

/// The variable holding the random secret every web UI replica shares, the
/// token key is derived from where set (see [`TOKEN_KEY`])
pub const TOKEN_SECRET_ENV: &str = "COREVPN_WEB_CSRF_KEY";

/// The fewest bytes [`TOKEN_SECRET_ENV`] may hold (counted as the Helm
/// chart's check of `secrets.csrfKey` counts them)
const TOKEN_SECRET_MIN_LEN: usize = 32;

/// [`TOKEN_SECRET_ENV`]'s value, if set (empty: unset)
fn token_secret() -> Option<String> {
    std::env::var(TOKEN_SECRET_ENV)
        .ok()
        .filter(|s| !s.is_empty())
}

/// Whether [`TOKEN_SECRET_ENV`] is set (else the key is the password's,
/// which the web UI warns of)
pub fn token_secret_set() -> bool {
    token_secret().is_some()
}

/// What is wrong with [`TOKEN_SECRET_ENV`], if anything (unset is fine:
/// the key is then the admin password's)
pub fn token_secret_problem() -> Option<String> {
    secret_var_problem(
        std::env::var(TOKEN_SECRET_ENV),
        super::auth::get_admin_password().as_deref(),
    )
}

/// [`token_secret_problem`] for `value`, the variable as read (one not
/// UTF-8 refused, never quietly taken as unset, which would make the key
/// the password's)
fn secret_var_problem(
    value: Result<String, std::env::VarError>,
    password: Option<&str>,
) -> Option<String> {
    match value {
        Err(std::env::VarError::NotUnicode(_)) => Some(format!(
            "{TOKEN_SECRET_ENV} is not valid UTF-8: set it to a random text secret, e.g. \
             from `openssl rand -base64 32`, or unset it"
        )),
        Err(std::env::VarError::NotPresent) => None,
        Ok(secret) => secret_problem(
            Some(&secret).filter(|s| !s.is_empty()).map(|s| s.as_str()),
            password,
        ),
    }
}

/// The fewest different characters [`TOKEN_SECRET_ENV`] may hold (e.g. never
/// one character repeated: no random secret is)
const TOKEN_SECRET_MIN_DISTINCT: usize = 8;

/// [`token_secret_problem`] for `secret`, beside the admin password
/// `password` (a secret is one HMAC away from its key, never slowed as a
/// password is: one that is the password, or blank, or barely varied, is
/// no random secret, and refused)
fn secret_problem(secret: Option<&str>, password: Option<&str>) -> Option<String> {
    let secret = secret?;
    let fix = "set it to a random one, e.g. from `openssl rand -base64 32`, or unset it";
    if secret.len() < TOKEN_SECRET_MIN_LEN {
        return Some(format!(
            "{TOKEN_SECRET_ENV} is shorter than {TOKEN_SECRET_MIN_LEN} bytes (ASCII \
             characters): {fix}"
        ));
    }
    if secret.trim().is_empty() {
        return Some(format!("{TOKEN_SECRET_ENV} is blank: {fix}"));
    }
    if password.is_some_and(|p| p == secret) {
        return Some(format!(
            "{TOKEN_SECRET_ENV} is the admin password, which it would make quick to guess: {fix}"
        ));
    }
    // (characters, as the Helm chart's check counts them)
    let distinct = secret
        .chars()
        .collect::<std::collections::HashSet<_>>()
        .len();
    if distinct < TOKEN_SECRET_MIN_DISTINCT {
        return Some(format!(
            "{TOKEN_SECRET_ENV} holds under {TOKEN_SECRET_MIN_DISTINCT} different characters, \
             which no random secret does: {fix}"
        ));
    }
    None
}

/// The token key from the shared random secret `secret` (no slow
/// derivation: a random secret is no password to guess)
fn token_key_from_secret(secret: &str) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes())
        .expect("HMAC takes a key of any length");
    mac.update(b"corevpn web UI CSRF token key from secret v1");
    mac.finalize().into_bytes().into()
}

/// The token key, prepared as the web UI starts (in a test, unprepared:
/// for no deployment)
fn token_key() -> &'static [u8; 32] {
    #[cfg(test)]
    {
        TOKEN_KEY.get_or_init(|| token_key_from(Some("test password"), b"", &token_key_params()))
    }
    #[cfg(not(test))]
    {
        // (unprepared, e.g. a router served without run_web_ui: this
        // process's own random key, said once; never Argon2 in a request,
        // which would stall the worker running it)
        TOKEN_KEY.get_or_init(unprepared_token_key)
    }
}

#[cfg(test)]
thread_local! {
    /// How many Argon2 derivations [`token_key_from`] ran on this thread
    static DERIVATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The token key for a web UI whose key was never prepared: this process's
/// own, random (no Argon2 work in the request that first needs it; other
/// replicas refuse its forms, as is said)
fn unprepared_token_key() -> [u8; 32] {
    tracing::warn!(
        "The CSRF token key was not prepared as the web UI started: this process uses \
         its own random key (other replicas refuse its forms)"
    );
    token_key_from(None, b"", &token_key_params())
}

/// What names `config`'s deployment for the token key's salt: its public
/// host, every replica's alike, its install's own random salt where setup
/// wrote one, and its CA certificate `ca_cert` where it could be read
/// (unique to the install, its key made there, so a config that predates
/// the salt, e.g. an upgrade's, is never salted by its host alone)
pub fn deployment_of(config: &corevpn_config::ServerConfig, ca_cert: Option<&[u8]>) -> Vec<u8> {
    let mut deployment = config.server.public_host.clone().into_bytes();
    if let Some(salt) = config
        .server
        .web_ui_salt
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        deployment.push(0);
        deployment.extend_from_slice(salt.as_bytes());
    }
    if let Some(ca_cert) = ca_cert.filter(|c| !c.is_empty()) {
        deployment.extend_from_slice(b"\0ca\0");
        deployment.extend_from_slice(&<Sha256 as sha2::Digest>::digest(ca_cert));
    }
    deployment
}

/// The token key's Argon2id salt for the deployment `deployment` names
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

/// The token key for admin password `password` in the deployment
/// `deployment` names, at cost `params`; random (this process's
/// alone) with none, as the web UI then serves no form anyway
fn token_key_from(password: Option<&str>, deployment: &[u8], params: &argon2::Params) -> [u8; 32] {
    match password {
        Some(password) if !password.is_empty() => {
            #[cfg(test)]
            DERIVATIONS.with(|n| n.set(n.get() + 1));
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

pub(crate) fn unix_now() -> u64 {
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
    // (only the exact spelling made, so one token has one: e.g. never a
    // zero-padded expiry or an upper-case signature, which a store of used
    // tokens would take for another)
    let Ok(expires_at) = expires.parse::<u64>() else {
        return false;
    };
    if expires_at.to_string() != expires
        || !signature
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }
    let expires = expires_at;
    if expires <= now || signature.len() != 64 {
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
/// host, so reaching the web UI both ways never shuts either out. `__Host-`
/// (Secure, `Path=/`, no `Domain`, as it is set): a browser refuses one a
/// sibling subdomain sets for the parent domain, never sending it ahead of
/// the web UI's own
pub const SECURE_SESSION_COOKIE: &str = "__Host-corevpn_session";

/// Its name before it was `__Host-`: a form posted with only this one was
/// opened before the upgrade (told so)
const OLD_SECURE_SESSION_COOKIE: &str = "__Secure-corevpn_session";

/// Put in a signed-in request by the login check: its page's response
/// gives the browser a new session (see [`session_middleware`]), one this
/// process issued, so the login's pacing knows the browser (see
/// `auth::Pacer`)
#[derive(Clone, Copy, Debug)]
pub struct RenewSession;

/// Put in a signed-in request by the login check: the session its browser
/// is known by, preferred among several the request sends under one name
/// (e.g. one a sibling subdomain set, sent ahead of it)
#[derive(Clone, Debug)]
pub struct PreferredSession(pub String);

/// A browser's session id (see [`SESSION_COOKIE`]), put in each signed-in
/// request by [`session_middleware`]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionId(pub String);

/// Every well-formed session id a request's `Cookie` headers carry under
/// `name`, in the order sent
fn sessions_from_cookies<'a>(name: &str, cookies: impl Iterator<Item = &'a str>) -> Vec<String> {
    cookies
        .flat_map(|header| header.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(n, _)| *n == name)
        .map(|(_, value)| value.trim())
        .filter(|value| value.len() == 32 && value.bytes().all(|b| b.is_ascii_alphanumeric()))
        // (a browser sends one or two; never more read, so a request
        // stuffed with them costs no more than one that is not)
        .take(MOST_SESSIONS_READ)
        .map(str::to_string)
        .collect()
}

/// The most session ids read from a request under one cookie name
const MOST_SESSIONS_READ: usize = 8;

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

/// The session ids a request's `Cookie` headers carry, under either name
pub fn sessions_sent(headers: &header::HeaderMap) -> Vec<String> {
    // (every one, never the first alone: one a sibling subdomain set under
    // the same name may come ahead of the browser's own)
    [SESSION_COOKIE, SECURE_SESSION_COOKIE]
        .into_iter()
        .flat_map(|name| {
            sessions_from_cookies(
                name,
                headers
                    .get_all(header::COOKIE)
                    .iter()
                    .filter_map(|v| v.to_str().ok()),
            )
        })
        .collect()
}

/// The session id a response's `Set-Cookie` gives the browser, if it sets
/// one (see [`session_middleware`]): one made here, never one a request
/// brought (e.g. planted by a sibling subdomain)
pub fn session_issued(headers: &header::HeaderMap) -> Option<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|set| {
            let pair = set.split(';').next()?;
            [SESSION_COOKIE, SECURE_SESSION_COOKIE]
                .into_iter()
                .find_map(|name| session_from_cookies(name, std::iter::once(pair)))
        })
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
/// (under auto, the request's word on it taken only if `believed`, see
/// [`super::auth::proxy_headers_believed`])
fn cookie_secure(mode: SecureCookie, headers: &header::HeaderMap, believed: bool) -> bool {
    match mode {
        SecureCookie::Auto => believed && reached_over_https(headers),
        SecureCookie::Always => true,
        SecureCookie::Never => false,
    }
}

/// Whether a request reached the web UI over HTTPS, as a TLS proxy in front of
/// it says (`X-Forwarded-Proto`, or, only where none is sent, `Forwarded`'s
/// `proto`; its first hop): then the session cookie is Secure, never sent over
/// plain HTTP to the same host. The first hop is the outermost proxy's, as one
/// behind it appends its own (e.g. `https, http` from a TLS load balancer in
/// front of a plain one), so that proxy must set the header itself, never
/// append to a client's. (A proxy that passes on a client's own header is told
/// apart by none of this: `--secure-cookie never` there.)
fn reached_over_https(headers: &header::HeaderMap) -> bool {
    let first = |v: &header::HeaderValue| {
        v.to_str()
            .ok()
            .and_then(|s| s.split(',').next())
            .map(|s| s.trim().to_ascii_lowercase())
    };
    // (X-Forwarded-Proto, if sent, alone: a proxy that sets it, as the
    // docs say, never has a client's own Forwarded read beside it)
    if let Some(proto) = headers.get("x-forwarded-proto") {
        return first(proto).is_some_and(|p| p == "https");
    }
    headers
        .get(header::FORWARDED)
        .and_then(first)
        .is_some_and(|hop| {
            hop.split(';')
                .filter_map(|pair| pair.trim().split_once('='))
                .any(|(k, v)| k == "proto" && v.trim_matches('"') == "https")
        })
}

/// A new random session id
fn new_session_id() -> String {
    rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(32)
        .map(char::from)
        .collect()
}

/// Where a form posted to `path` without the session cookie goes back to
/// (see [`session_middleware`]): its own form's page, which sets the cookie
/// (the refusal itself says why, so the page is plain); none for a path no
/// form posts to, which the router answers (e.g. 405)
fn cookie_refused_page(path: &str) -> Option<&'static str> {
    // (the exact path: e.g. /admin/clients/, which takes no POST, is the
    // router's to answer)
    FORM_POSTS
        .iter()
        .find(|(posted, _)| *posted == path)
        .map(|(_, page)| *page)
}

/// Every path a form posts to, with its form's page: the router's POST
/// routes, each of which a test checks is here (one missing would take a
/// post without the cookie to its handler, which can never accept it)
pub const FORM_POSTS: [(&str, &str); 3] = [
    ("/admin/clients", "/admin/clients/new"),
    (
        "/admin/clients/quick-generate",
        "/admin/clients/quick-generate",
    ),
    ("/admin/clients/revoke", "/admin/clients"),
];

/// Whether a form posted without its session cookie, over HTTPS if
/// `secure`, with `other_sent` (the other scheme's), was opened over plain
/// HTTP and posted over HTTPS
/// (the one way a browser shows: it never sends the HTTPS one, Secure, over
/// plain HTTP): only under `auto`, where the cookie follows the scheme
/// (under `always` or `never`, one left from an earlier mode)
fn scheme_switched(mode: SecureCookie, secure: bool, other_sent: bool) -> bool {
    other_sent && secure && mode == SecureCookie::Auto
}

/// Why a form posted without its session cookie was refused, under `mode`,
/// `switched` (see [`scheme_switched`]), its request's `headers`: under
/// `always`, a request saying nothing of HTTPS likely came from a browser
/// on plain HTTP, which never keeps the Secure cookie
/// (`believed`: whether the request's word on how it was reached is taken,
/// see [`super::auth::proxy_headers_believed`])
fn refused_why(
    mode: SecureCookie,
    switched: bool,
    headers: &header::HeaderMap,
    believed: bool,
) -> &'static str {
    let old = session_from_cookies(
        OLD_SECURE_SESSION_COOKIE,
        headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok()),
    );
    if switched {
        super::routes::COOKIE_SWITCHED
    } else if old.is_some() {
        super::routes::COOKIE_RENAMED
    } else if mode == SecureCookie::Always && !(believed && reached_over_https(headers)) {
        super::routes::COOKIE_SECURE_ONLY
    } else {
        super::routes::COOKIE_NOT_SENT
    }
}

/// Gives each request its browser's session (see [`SessionId`]), from its
/// cookie, or a new one, set on the response (HttpOnly; SameSite=Lax:
/// never sent with another site's POST, yet kept when a link from
/// elsewhere opens the web UI, so its open forms stay good). Pages opened
/// at once before a browser has one each get their own, of which the
/// browser keeps the last: another's forms then say they expired, and a
/// reload makes them good
pub async fn session_middleware(mut request: Request, next: Next) -> Response {
    let mode = SECURE_COOKIE.get().copied().unwrap_or(SecureCookie::Auto);
    // (under auto, what a request says of how it was reached believed only
    // from a trusted proxy, once any is set)
    let peer = request
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|info| info.0.ip());
    let believed = super::auth::proxy_headers_believed(peer);
    let secure = cookie_secure(mode, request.headers(), believed);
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
    // (the other scheme's cookie sent instead, e.g. a page opened over
    // plain HTTP whose form is now posted through an HTTPS proxy)
    let other = if secure {
        SESSION_COOKIE
    } else {
        SECURE_SESSION_COOKIE
    };
    let switched = scheme_switched(
        mode,
        secure,
        session_from_cookies(
            other,
            request
                .headers()
                .get_all(header::COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok()),
        )
        .is_some(),
    );
    // (a new one is set only from a page's GET: a POST without the cookie,
    // e.g. another site's form, which SameSite=Lax keeps it from, must
    // never replace the browser's, expiring its open forms)
    let is_page = matches!(
        *request.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    );
    // (renewed, as the login check asks (see [`RenewSession`]), only on a
    // page: its open forms expire, as they would for a new browser)
    let renew = is_page && request.extensions().get::<RenewSession>().is_some();
    // (the one the login check knows this browser by, if sent: never
    // another of the same name sent ahead of it)
    let sent = sessions_from_cookies(name, cookies);
    let preferred = request
        .extensions()
        .get::<PreferredSession>()
        .map(|p| p.0.clone())
        .filter(|p| sent.contains(p));
    let chosen = preferred.or_else(|| sent.into_iter().next());
    let (id, new) = match chosen.filter(|_| !renew) {
        Some(id) => (id, false),
        None => (new_session_id(), true),
    };
    // (a form posted without the cookie: its token, made for the cookie's
    // session, can never be good, nor can a form renewed for a session the
    // browser is never given; back to the form's page, which sets one,
    // saying why)
    // (POST only, which every form uses, to a form's path: another method
    // or path, e.g. one a route has no POST for, gets the router's own
    // answer, such as 405)
    let form_page = (new && request.method() == axum::http::Method::POST)
        .then(|| cookie_refused_page(request.uri().path()))
        .flatten();
    if let Some(form_page) = form_page {
        if mode == SecureCookie::Always {
            static WARNED: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                tracing::warn!(
                    "A form was posted without the web UI's session cookie under \
                     --secure-cookie always (e.g. another site's form, which no cookie \
                     reaches, or a browser on plain HTTP, which drops a Secure cookie: if \
                     every form is refused, reach the web UI over HTTPS, or use auto)"
                );
            }
        }
        // (refused as such, 403, never a redirect a script would follow to
        // a page and take for success)
        return axum::response::IntoResponse::into_response((
            axum::http::StatusCode::FORBIDDEN,
            axum::response::Html(super::templates::cookie_refused(
                form_page,
                refused_why(mode, switched, request.headers(), believed),
            )),
        ));
    }
    request.extensions_mut().insert(SessionId(id.clone()));
    let mut response = next.run(request).await;
    // (renewed only by a page shown: never a stray request, e.g. a GET of a
    // route that has none (405), whose new session no form needs, expiring
    // the open ones)
    let shown = response.status().is_success()
        && response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|t| t.starts_with("text/html"));
    if new && is_page && (!renew || shown) {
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

/// When `token` expires (its own first field), in seconds since the Unix
/// epoch, by the wall clock its check reads; 0 if it has none
pub(crate) fn token_expiry(token: &str) -> u64 {
    token
        .split('.')
        .next()
        .and_then(|expires| expires.parse().ok())
        .unwrap_or(0)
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
    async fn the_preferred_session_is_used_among_several_sent() {
        use tower::ServiceExt as _;
        let (planted, known) = ("p".repeat(32), "k".repeat(32));
        let router = axum::Router::new()
            .route(
                "/",
                axum::routing::get(
                    |axum::Extension(s): axum::Extension<SessionId>| async move { s.0 },
                ),
            )
            .layer(axum::middleware::from_fn(session_middleware))
            .layer(axum::Extension(PreferredSession(known.clone())));
        let request = axum::http::Request::builder()
            .uri("/")
            .header(
                header::COOKIE,
                format!("{SESSION_COOKIE}={planted}; {SESSION_COOKIE}={known}"),
            )
            .body(axum::body::Body::empty())
            .unwrap();
        let page = router.oneshot(request).await.unwrap();
        let body = axum::body::to_bytes(page.into_body(), 1024).await.unwrap();
        assert_eq!(body, known.as_bytes());
        // (both sent, for the pacing to find the one it knows)
        let mut headers = header::HeaderMap::new();
        headers.insert(
            header::COOKIE,
            header::HeaderValue::from_str(&format!(
                "{SESSION_COOKIE}={planted}; {SESSION_COOKIE}={known}"
            ))
            .unwrap(),
        );
        assert_eq!(sessions_sent(&headers), [planted, known]);
    }

    #[tokio::test]
    async fn a_renewed_session_replaces_the_one_sent_on_a_page_only() {
        use tower::ServiceExt as _;
        let router = axum::Router::new()
            .route(
                "/",
                axum::routing::get(
                    |axum::Extension(s): axum::Extension<SessionId>| async move {
                        axum::response::Html(s.0)
                    },
                )
                .post(|axum::Extension(s): axum::Extension<SessionId>| async move { s.0 }),
            )
            .route("/form-only", axum::routing::post(|| async { "posted" }))
            .route("/plain", axum::routing::get(|| async { "plain" }))
            .route(
                "/missing",
                axum::routing::get(|| async {
                    (
                        axum::http::StatusCode::NOT_FOUND,
                        axum::response::Html("missing"),
                    )
                }),
            )
            .layer(axum::middleware::from_fn(session_middleware))
            .layer(axum::Extension(RenewSession));
        let id = "c".repeat(32);
        let cookie = format!("{SESSION_COOKIE}={id}");
        let request = |method: &str| {
            axum::http::Request::builder()
                .method(method)
                .uri("/")
                .header(header::COOKIE, &cookie)
                .body(axum::body::Body::empty())
                .unwrap()
        };
        // (a page: a new session, set, never the one sent)
        let page = router.clone().oneshot(request("GET")).await.unwrap();
        let issued = session_issued(page.headers()).unwrap();
        assert_ne!(issued, id);
        // (a form's POST: the one sent kept, its token still good)
        let posted = router.clone().oneshot(request("POST")).await.unwrap();
        assert!(posted.headers().get(header::SET_COOKIE).is_none());
        let body = axum::body::to_bytes(posted.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(body, id.as_bytes());
        // (a stray GET, of a route with none (405), or anything but a page
        // shown: never renewed, the open forms kept)
        for path in ["/form-only", "/plain", "/missing"] {
            let stray = router
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .uri(path)
                        .header(header::COOKIE, &cookie)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert!(stray.headers().get(header::SET_COOKIE).is_none(), "{path}");
        }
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
        // (as a __Host- cookie must be: Path=/, no Domain)
        assert!(set.starts_with("__Host-"), "{set}");
        assert!(set.contains("; Path=/;"), "{set}");
        assert!(!set.to_ascii_lowercase().contains("domain="), "{set}");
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
        // (X-Forwarded-Proto, sent, alone: a client's own Forwarded beside
        // it never read)
        let mut both = header::HeaderMap::new();
        both.insert(
            "x-forwarded-proto",
            header::HeaderValue::from_static("http"),
        );
        both.insert(
            header::FORWARDED,
            header::HeaderValue::from_static("proto=https"),
        );
        assert!(!reached_over_https(&both));
    }

    #[test]
    fn only_a_few_sessions_are_read_from_a_request() {
        let many = (0..100)
            .map(|n| format!("{SESSION_COOKIE}={n:032}"))
            .collect::<Vec<_>>()
            .join("; ");
        let mut headers = header::HeaderMap::new();
        headers.insert(
            header::COOKIE,
            header::HeaderValue::from_str(&many).unwrap(),
        );
        assert_eq!(sessions_sent(&headers).len(), MOST_SESSIONS_READ);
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
        let token_key_from = |password| token_key_from(password, b"vpn.example.com", &params);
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
            &token_key_salt(b"vpn.example.com"),
            &mut argon2id,
        )
        .unwrap();
        assert_eq!(a, argon2id);
        // (salted with the deployment: another's key differs)
        assert_ne!(
            a,
            super::token_key_from(Some("Zk3+q0r1/aB9xYw="), b"vpn.example.org", &params)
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
    fn a_token_is_good_only_as_made() {
        // (never another spelling of the same token, which a store of
        // issues by token would take for another)
        let key = [7; 32];
        let token = token_for(&key, "s", 1_000);
        assert!(token_valid(&key, "s", &token, 1_000));
        let upper = {
            let (head, sig) = token.rsplit_once('.').unwrap();
            format!("{head}.{}", sig.to_uppercase())
        };
        assert!(!token_valid(&key, "s", &upper, 1_000));
        assert!(!token_valid(&key, "s", &format!("0{token}"), 1_000));
        assert!(!token_valid(&key, "s", &format!("+{token}"), 1_000));
    }

    #[test]
    fn a_shared_secret_makes_the_key_where_set() {
        let secret = "0123456789abcdefghijklmnopqrstuv".to_string();
        let a = super::token_key_from_secret(&secret);
        assert_eq!(a, super::token_key_from_secret(&secret));
        assert_ne!(a, super::token_key_from_secret(&"r".repeat(32)));
        // (never the password's key, nor the secret itself)
        let params = argon2::Params::new(8, 1, 1, Some(32)).unwrap();
        assert_ne!(a, token_key_from(Some(&secret), b"", &params));
        assert_ne!(&a[..], secret.as_bytes());
        // (one too short to be random refused; none is fine)
        assert!(super::secret_problem(Some("short"), None).is_some());
        assert!(super::secret_problem(Some(&"x".repeat(31)), None).is_some());
        assert!(super::secret_problem(Some(&secret), None).is_none());
        assert!(super::secret_problem(None, None).is_none());
        // (blank, the admin password, or barely varied: no random secret)
        assert!(super::secret_problem(Some(&" ".repeat(32)), None).is_some());
        assert!(super::secret_problem(Some(&"ab".repeat(16)), None).is_some());
        assert!(super::secret_problem(Some(&secret), Some(&secret)).is_some());
        assert!(super::secret_problem(Some(&secret), Some("other")).is_none());
        // (as read: one not UTF-8 refused, never taken as unset)
        assert!(
            super::secret_var_problem(
                Err(std::env::VarError::NotUnicode(std::ffi::OsString::from(
                    "x"
                ))),
                None
            )
            .is_some()
        );
        assert!(super::secret_var_problem(Err(std::env::VarError::NotPresent), None).is_none());
        assert!(super::secret_var_problem(Ok(String::new()), None).is_none());
        assert!(super::secret_var_problem(Ok("short".into()), None).is_some());
        // (bytes, as the Helm chart counts them: 16 two-byte characters pass)
        assert!(super::secret_problem(Some(&"éàüöçñßø".repeat(2)), None).is_none());
    }

    #[test]
    fn an_unprepared_key_is_random_and_quick() {
        // (no Argon2 work: derivations counted on this thread, never timed,
        // which a loaded machine could upset)
        let derivations = || DERIVATIONS.with(std::cell::Cell::get);
        let before = derivations();
        let a = super::unprepared_token_key();
        let b = super::unprepared_token_key();
        assert_ne!(a, b);
        assert_eq!(derivations(), before);
        // (one from a password: counted)
        token_key_from(Some("pw"), b"", &token_key_params());
        assert_eq!(derivations(), before + 1);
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
    fn only_auto_blames_a_scheme_switch() {
        assert!(scheme_switched(SecureCookie::Auto, true, true));
        assert!(!scheme_switched(SecureCookie::Auto, true, false));
        assert!(!scheme_switched(SecureCookie::Always, true, true));
        // (under always, a request saying nothing of HTTPS told to reach the
        // web UI over HTTPS; one through a TLS proxy told as before)
        let plain = header::HeaderMap::new();
        let mut tls = header::HeaderMap::new();
        tls.insert(
            "x-forwarded-proto",
            header::HeaderValue::from_static("https"),
        );
        assert_eq!(
            refused_why(SecureCookie::Always, false, &plain, true),
            super::super::routes::COOKIE_SECURE_ONLY
        );
        assert_eq!(
            refused_why(SecureCookie::Always, false, &tls, true),
            super::super::routes::COOKIE_NOT_SENT
        );
        // (from a peer not trusted, once proxies are: its word on HTTPS not
        // taken, so told to reach the web UI over HTTPS)
        assert_eq!(
            refused_why(SecureCookie::Always, false, &tls, false),
            super::super::routes::COOKIE_SECURE_ONLY
        );
        assert_eq!(
            refused_why(SecureCookie::Auto, false, &plain, true),
            super::super::routes::COOKIE_NOT_SENT
        );
        assert_eq!(
            refused_why(SecureCookie::Auto, true, &tls, true),
            super::super::routes::COOKIE_SWITCHED
        );
        // (only the cookie of the web UI before its upgrade: told so)
        let mut old = tls.clone();
        old.insert(
            header::COOKIE,
            header::HeaderValue::from_str(&format!(
                "{OLD_SECURE_SESSION_COOKIE}={}",
                "a".repeat(32)
            ))
            .unwrap(),
        );
        assert_eq!(
            refused_why(SecureCookie::Auto, false, &old, true),
            super::super::routes::COOKIE_RENAMED
        );
        assert!(!scheme_switched(SecureCookie::Never, false, true));
        // (a plain-HTTP post with only the Secure cookie, e.g. a proxy hop
        // that dropped X-Forwarded-Proto: never said to be HTTP to HTTPS)
        assert!(!scheme_switched(SecureCookie::Auto, false, true));
    }

    #[tokio::test]
    async fn a_post_without_its_cookie_goes_back_to_its_form() {
        use tower::ServiceExt as _;
        let router = axum::Router::new()
            .route(
                "/admin/clients",
                axum::routing::post(|| async { "created" }),
            )
            .route(
                "/admin/clients/revoke",
                axum::routing::post(|| async { "revoked" }),
            )
            .route(
                "/admin/settings",
                axum::routing::get(|| async { "settings" }),
            )
            .layer(axum::middleware::from_fn(session_middleware));
        let post = |path: &str, cookie: Option<String>| {
            let mut request = axum::http::Request::builder().method("POST").uri(path);
            if let Some(cookie) = cookie {
                request = request.header(header::COOKIE, cookie);
            }
            request.body(axum::body::Body::empty()).unwrap()
        };
        let body = |response: Response| async move {
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            String::from_utf8_lossy(&bytes).to_string()
        };
        let bare = router
            .clone()
            .oneshot(post("/admin/clients", None))
            .await
            .unwrap();
        assert_eq!(bare.status(), 403);
        assert!(bare.headers().get(header::SET_COOKIE).is_none());
        let bare = body(bare).await;
        assert!(bare.contains(r#"href="/admin/clients/new""#));
        assert!(!bare.contains("opened over plain HTTP"));
        // (a page opened over plain HTTP, its form posted over HTTPS, as a
        // TLS proxy says: its plain cookie sent, never the Secure one; told
        // the scheme changed, never that cookies are blocked)
        let switched = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/admin/clients")
                    .header("x-forwarded-proto", "https")
                    .header(
                        header::COOKIE,
                        format!("{SESSION_COOKIE}={}", new_session_id()),
                    )
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(switched.status(), 403);
        assert!(body(switched).await.contains("opened over plain HTTP"));
        let revoke = router
            .clone()
            .oneshot(post("/admin/clients/revoke", None))
            .await
            .unwrap();
        assert_eq!(revoke.status(), 403);
        assert!(body(revoke).await.contains(r#"href="/admin/clients""#));
        // (a POST to a page no form posts to: the router's own answer)
        let settings = router
            .clone()
            .oneshot(post("/admin/settings", None))
            .await
            .unwrap();
        assert_eq!(settings.status(), 405);
        let slashed = router
            .clone()
            .oneshot(post("/admin/clients/", None))
            .await
            .unwrap();
        assert_ne!(slashed.status(), 403);
        // (another method: the router's own answer, never the refusal)
        let delete = router
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("DELETE")
                    .uri("/admin/clients")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(delete.status(), 405);
        // (with its cookie: on to the handler)
        let with = router
            .oneshot(post(
                "/admin/clients",
                Some(format!("{SESSION_COOKIE}={}", "A".repeat(32))),
            ))
            .await
            .unwrap();
        assert_eq!(body(with).await, "created");
    }

    #[test]
    fn the_cookie_is_secure_as_configured() {
        let mut https = header::HeaderMap::new();
        https.insert(
            "x-forwarded-proto",
            header::HeaderValue::from_static("https"),
        );
        let plain = header::HeaderMap::new();
        assert!(cookie_secure(SecureCookie::Auto, &https, true));
        assert!(!cookie_secure(SecureCookie::Auto, &plain, true));
        assert!(cookie_secure(SecureCookie::Always, &plain, true));
        assert!(!cookie_secure(SecureCookie::Never, &https, true));
        // (from a peer not trusted, once proxies are: never taken at its
        // word under auto; always still always)
        assert!(!cookie_secure(SecureCookie::Auto, &https, false));
        assert!(cookie_secure(SecureCookie::Always, &plain, false));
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

    #[test]
    fn a_session_is_read_as_sent_and_as_issued() {
        let id = "a".repeat(32);
        let mut sent = header::HeaderMap::new();
        sent.insert(
            header::COOKIE,
            header::HeaderValue::from_str(&format!("other=1; {SECURE_SESSION_COOKIE}={id}"))
                .unwrap(),
        );
        assert_eq!(sessions_sent(&sent), std::slice::from_ref(&id));
        let mut issued = header::HeaderMap::new();
        issued.append(
            header::SET_COOKIE,
            header::HeaderValue::from_static("other=2; Path=/"),
        );
        assert_eq!(session_issued(&issued), None);
        // (only the cookie a Set-Cookie sets, its first pair: never a name
        // among its attributes)
        let mut attribute = header::HeaderMap::new();
        attribute.append(
            header::SET_COOKIE,
            header::HeaderValue::from_str(&format!("other=3; {SESSION_COOKIE}={id}")).unwrap(),
        );
        assert_eq!(session_issued(&attribute), None);
        issued.append(
            header::SET_COOKIE,
            header::HeaderValue::from_str(&format!("{SESSION_COOKIE}={id}; Path=/; HttpOnly"))
                .unwrap(),
        );
        assert_eq!(session_issued(&issued), Some(id));
    }

    #[test]
    fn each_install_salts_its_key_apart() {
        let mut one = corevpn_config::ServerConfig::default_config("vpn.example.com");
        // (neither salt nor CA: the host alone)
        assert_eq!(deployment_of(&one, None), b"vpn.example.com");
        // (no salt, e.g. a config from before it: its own CA sets it apart)
        assert_ne!(
            token_key_salt(&deployment_of(&one, Some(b"ca one"))),
            token_key_salt(&deployment_of(&one, Some(b"ca two")))
        );
        assert_ne!(
            deployment_of(&one, Some(b"ca one")),
            deployment_of(&one, None)
        );
        one.server.web_ui_salt = Some("aa".into());
        let mut other = one.clone();
        other.server.web_ui_salt = Some("bb".into());
        assert_ne!(deployment_of(&one, None), deployment_of(&other, None));
        assert_ne!(
            token_key_salt(&deployment_of(&one, Some(b"ca"))),
            token_key_salt(&deployment_of(&other, Some(b"ca")))
        );
    }
}

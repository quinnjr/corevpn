//! HTTP Basic Authentication for Admin UI
//!
//! Protects the admin interface with HTTP Basic Auth.
//! Password is set via the `COREVPN_ADMIN_PASSWORD` environment variable.

use axum::{
    body::Body,
    http::{Request, Response, StatusCode, header},
    middleware::Next,
};
use base64::Engine;

/// Environment variable name for admin password
pub const ADMIN_PASSWORD_ENV: &str = "COREVPN_ADMIN_PASSWORD";

/// Default admin username
pub const ADMIN_USERNAME: &str = "admin";

/// Passwords this project published, which anyone could sign in with: the
/// literal text an older `install.sh` hint wrote (single-quoted, so never
/// run), the Compose file's old default, the placeholders older package
/// hints printed, those the Kubernetes manifests still hold for the admin
/// to replace (applied unchanged, the web UI refuses to start), and the
/// docs site's old default and API examples
const PUBLISHED_PASSWORDS: &[&str] = &[
    "$(openssl rand -base64 32)",
    "changeme",
    "your-secure-password",
    "your-password",
    "CHANGE_ME_GENERATE_SECURE_PASSWORD",
    "YOUR_PASSWORD_HERE",
    "admin",
    "password",
];

/// Why `password` cannot be the admin password, if it cannot: empty (which
/// no login matches), or one this project published
pub fn password_problem(password: &str) -> Option<&'static str> {
    let trimmed = password.trim();
    if trimmed.is_empty() {
        return Some("is empty");
    }
    // (a control character, e.g. the line break a Secret made from a file
    // ends in, blanks after it or not: no login typed matches it, compared
    // as it is; blanks are kept, as Basic auth sends them as typed)
    if password.chars().any(char::is_control) {
        return Some(
            "holds a control character (e.g. a file's line break), which no login matches: \
             remove it",
        );
    }
    // (in any case: `Admin` or `CHANGEME` is as easily guessed)
    if PUBLISHED_PASSWORDS
        .iter()
        .any(|published| published.eq_ignore_ascii_case(trimmed))
    {
        return Some(
            "is one this project published as an example or default, which anyone \
             could sign in with (e.g. what an older install.sh hint wrote)",
        );
    }
    None
}

/// Why the configured admin password cannot be used, if it cannot: unset,
/// not UTF-8, empty, or published (see [`password_problem`])
pub fn auth_problem() -> Option<&'static str> {
    problem_of(std::env::var(ADMIN_PASSWORD_ENV))
}

/// [`auth_problem`] for `value`, the variable as read
fn problem_of(value: Result<String, std::env::VarError>) -> Option<&'static str> {
    match value {
        Err(std::env::VarError::NotPresent) => Some("is not set"),
        Err(std::env::VarError::NotUnicode(_)) => Some("is not valid UTF-8"),
        Ok(password) => password_problem(&password),
    }
}

/// What a client is told when the admin password cannot be used (why, only
/// in the log)
pub(crate) const SIGN_IN_UNAVAILABLE: &str = "Sign-in is not available: see the web UI's log.";

fn refusal(problem: &str) -> String {
    format!("Admin password {problem}: set {ADMIN_PASSWORD_ENV} to a random password.")
}

/// Get the configured admin password
pub fn get_admin_password() -> Option<String> {
    std::env::var(ADMIN_PASSWORD_ENV).ok()
}

/// HTTP Basic Authentication middleware
///
/// Requires the `COREVPN_ADMIN_PASSWORD` environment variable to be set.
/// Username is always "admin".
pub async fn require_auth(request: Request<Body>, next: Next) -> Response<Body> {
    // Get expected password from environment
    // (one that cannot be used: refused, saying why)
    let expected_password = match (get_admin_password(), auth_problem()) {
        (Some(p), None) => p,
        (_, problem) => {
            // (why, in the log only: a client, signed in or not, is never
            // told how the password is misconfigured)
            // (once for each reason in turn: `run_web_ui` refuses to start
            // with such a password, so this answers only a router served
            // some other way, never a log line for each request, yet a new
            // reason is always said)
            static LAST: std::sync::Mutex<Option<&'static str>> = std::sync::Mutex::new(None);
            let problem = problem.unwrap_or("is not set");
            if newly_told(&LAST, problem) {
                tracing::warn!("{}", refusal(problem));
            }
            return unavailable_response();
        }
    };

    // Extract Authorization header
    let auth_header = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok());

    match auth_header.and_then(basic_credentials) {
        Some(encoded) => {
            // Decode base64 credentials
            let decoded = match base64::engine::general_purpose::STANDARD.decode(encoded) {
                Ok(d) => d,
                Err(_) => return unauthorized_response(None),
            };

            let credentials = match String::from_utf8(decoded) {
                Ok(c) => c,
                Err(_) => return unauthorized_response(None),
            };

            // Parse username:password
            let mut parts = credentials.splitn(2, ':');
            let username = parts.next().unwrap_or("");
            let password = parts.next().unwrap_or("");

            // Verify credentials (constant-time comparison for password)
            if username == ADMIN_USERNAME && constant_time_eq(password, &expected_password) {
                // Authentication successful
                next.run(request).await
            } else {
                unauthorized_response(None)
            }
        }
        _ => {
            // No or invalid Authorization header
            unauthorized_response(None)
        }
    }
}

/// Generate 401 Unauthorized response with WWW-Authenticate header
fn unauthorized_response(message: Option<&str>) -> Response<Body> {
    let body = message.unwrap_or("Unauthorized. Please provide valid credentials.");

    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(
            header::WWW_AUTHENTICATE,
            "Basic realm=\"CoreVPN Admin\", charset=\"UTF-8\"",
        )
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(body.to_string()))
        .unwrap()
}

/// Sign-in unavailable, the admin password not usable: 503, without a
/// Basic-auth challenge, so a browser shows the text, never a login prompt
/// no password could pass
fn unavailable_response() -> Response<Body> {
    Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(SIGN_IN_UNAVAILABLE))
        .unwrap()
}

/// Constant-time string comparison to prevent timing attacks
/// The encoded credentials of a `Basic` Authorization header, its scheme
/// matched in any case (RFC 7235: auth schemes are case-insensitive)
fn basic_credentials(header: &str) -> Option<&str> {
    let (scheme, encoded) = header.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("basic")
        .then(|| encoded.trim_start())
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;

    if a.len() != b.len() {
        return false;
    }

    a.as_bytes().ct_eq(b.as_bytes()).into()
}

/// Whether `problem` is not the one `last` holds, now holding it: a reason
/// logged once while it lasts, and again once another came between
fn newly_told(last: &std::sync::Mutex<Option<&'static str>>, problem: &'static str) -> bool {
    let mut last = last
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    last.replace(problem) != Some(problem)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_basic_scheme_is_matched_in_any_case() {
        for header in [
            "Basic YWRtaW46eA==",
            "basic YWRtaW46eA==",
            "BASIC  YWRtaW46eA==",
        ] {
            assert_eq!(
                super::basic_credentials(header),
                Some("YWRtaW46eA=="),
                "{header}"
            );
        }
        assert_eq!(super::basic_credentials("Bearer YWRtaW46eA=="), None);
        assert_eq!(super::basic_credentials("Basic"), None);
        assert_eq!(super::basic_credentials("Basicx YWRtaW46eA=="), None);
    }

    #[test]
    fn a_new_reason_for_an_unusable_password_is_logged_again() {
        let last = std::sync::Mutex::new(None);
        assert!(super::newly_told(&last, "is not set"));
        assert!(!super::newly_told(&last, "is not set"));
        assert!(super::newly_told(&last, "is a published example"));
        assert!(!super::newly_told(&last, "is a published example"));
        assert!(super::newly_told(&last, "is not set"));
    }

    #[test]
    fn a_password_that_cannot_be_used_is_told_why() {
        use std::env::VarError;
        assert_eq!(
            super::problem_of(Err(VarError::NotPresent)),
            Some("is not set")
        );
        assert_eq!(
            super::problem_of(Err(VarError::NotUnicode(std::ffi::OsString::from("x")))),
            Some("is not valid UTF-8")
        );
        assert_eq!(super::problem_of(Ok(String::new())), Some("is empty"));
        assert_eq!(super::problem_of(Ok("Zk3+q0r1/aB9xYw=".to_string())), None);
        let said = super::refusal("is empty");
        assert!(
            said.starts_with("Admin password is empty: set COREVPN_ADMIN_PASSWORD"),
            "{said}"
        );
    }

    #[test]
    fn a_published_or_empty_password_is_refused() {
        assert!(super::password_problem("").is_some());
        assert!(super::password_problem("  ").is_some());
        assert!(super::password_problem("$(openssl rand -base64 32)").is_some());
        assert!(super::password_problem("changeme").is_some());
        assert!(super::password_problem("admin").is_some());
        assert!(super::password_problem("password").is_some());
        // (in any case)
        assert!(super::password_problem("Admin").is_some());
        assert!(super::password_problem("CHANGEME").is_some());
        // (a line break at its end, which no login matches; blanks kept)
        assert!(super::password_problem("Zk3+q0r1/aB9xYw=\n").is_some());
        assert!(super::password_problem("Zk3+q0r1/aB9xYw=\r\n").is_some());
        // (any control character, a line break with blanks after it too)
        assert!(super::password_problem("Zk3+q0r1/aB9xYw=\n ").is_some());
        assert!(super::password_problem("Zk3+q0r1\taB9xYw=").is_some());
        assert!(super::password_problem(" Zk3+q0r1/aB9xYw= ").is_none());
        // (every placeholder a hint or manifest printed)
        for placeholder in [
            "your-secure-password",
            "your-password",
            "CHANGE_ME_GENERATE_SECURE_PASSWORD",
            "YOUR_PASSWORD_HERE",
        ] {
            assert!(
                super::password_problem(placeholder).is_some(),
                "{placeholder}"
            );
        }
        assert!(super::password_problem("Zk3+q0r1/aB9xYw=").is_none());
    }

    use super::*;

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq("password", "password"));
        assert!(!constant_time_eq("password", "wrong"));
        assert!(!constant_time_eq("short", "longer"));
    }
}

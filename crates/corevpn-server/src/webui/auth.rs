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
/// hints printed, and those the Kubernetes manifests still hold for the
/// admin to replace (applied unchanged, the web UI refuses to start)
const PUBLISHED_PASSWORDS: &[&str] = &[
    "$(openssl rand -base64 32)",
    "changeme",
    "your-secure-password",
    "your-password",
    "CHANGE_ME_GENERATE_SECURE_PASSWORD",
    "YOUR_PASSWORD_HERE",
];

/// Why `password` cannot be the admin password, if it cannot: empty (which
/// no login matches), or one this project published
pub fn password_problem(password: &str) -> Option<&'static str> {
    let password = password.trim();
    if password.is_empty() {
        return Some("is empty");
    }
    if PUBLISHED_PASSWORDS.contains(&password) {
        return Some(
            "is one this project published as an example or default, which anyone \
             could sign in with (e.g. what an older install.sh hint wrote)",
        );
    }
    None
}

/// Why the configured admin password cannot be used, if it cannot: unset,
/// empty, or published (see [`password_problem`])
pub fn auth_problem() -> Option<&'static str> {
    match get_admin_password() {
        None => Some("is not set"),
        Some(password) => password_problem(&password),
    }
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
            let problem = problem.unwrap_or("is not set");
            return unauthorized_response(Some(&format!(
                "Admin password {problem}: set {ADMIN_PASSWORD_ENV} to a random password."
            )));
        }
    };

    // Extract Authorization header
    let auth_header = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok());

    match auth_header {
        Some(auth) if auth.starts_with("Basic ") => {
            // Decode base64 credentials
            let encoded = &auth[6..];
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

/// Constant-time string comparison to prevent timing attacks
fn constant_time_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;

    if a.len() != b.len() {
        return false;
    }

    a.as_bytes().ct_eq(b.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_published_or_empty_password_is_refused() {
        assert!(super::password_problem("").is_some());
        assert!(super::password_problem("  ").is_some());
        assert!(super::password_problem("$(openssl rand -base64 32)").is_some());
        assert!(super::password_problem("changeme").is_some());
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

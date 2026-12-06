//! Web UI Routes
//!
//! HTTP handlers for the admin web interface.
//! All routes are protected by HTTP Basic Authentication.

use axum::{
    Router,
    extract::{Form, Path, State},
    http::StatusCode,
    middleware,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use serde::Deserialize;

use super::auth;
use super::csrf;
use super::state::WebUiState;
use super::templates;
use axum::extract::Request;
use axum::http::header;
use axum::middleware::Next;

/// Create the web UI router with authentication
pub fn create_router(state: WebUiState) -> Router {
    // Protected admin routes
    let admin_routes = Router::new()
        // Dashboard
        .route("/", get(dashboard))
        .route("/admin", get(dashboard))
        .route("/admin/", get(dashboard))
        // Clients
        .route("/admin/clients", get(clients_list))
        .route("/admin/clients/", get(clients_list))
        .route("/admin/clients/new", get(new_client_form))
        .route("/admin/clients", post(create_client))
        // POST with a CSRF token: a download issues a certificate, so a
        // cross-site GET (e.g. an <img> tag) must not trigger one
        .route("/admin/clients/{id}/download", post(download_client_config))
        .route(
            "/admin/clients/{id}/download/mobile",
            post(download_client_config_mobile),
        )
        .route("/admin/clients/{id}/revoke", post(revoke_client))
        .route("/admin/clients/revoke", post(revoke_client_by_name))
        .route("/admin/clients/quick-generate", get(quick_generate_form))
        .route(
            "/admin/clients/quick-generate",
            post(quick_generate_download),
        )
        // Sessions
        .route("/admin/sessions", get(sessions_list))
        .route("/admin/sessions/", get(sessions_list))
        .route("/admin/sessions/{id}/disconnect", post(disconnect_session))
        .route(
            "/admin/sessions/disconnect-all",
            post(disconnect_all_sessions),
        )
        // Settings
        .route("/admin/settings", get(settings_page))
        .route("/admin/settings/", get(settings_page))
        // Apply authentication middleware to all admin routes
        .layer(middleware::from_fn(auth::require_auth))
        .layer(middleware::from_fn(csrf_middleware))
        .layer(middleware::from_fn(csp_middleware))
        .with_state(state);

    // Combine with fallback (fallback doesn't need auth)
    admin_routes.fallback(not_found)
}

// ============================================================================
// Route Handlers
// ============================================================================

async fn dashboard(State(state): State<WebUiState>) -> Html<String> {
    let config = &state.config;
    let uptime = state.uptime();

    // Get stats from session manager
    let (active_clients, total_sessions) = {
        let sessions = state.session_manager.read();
        (
            sessions.active_sessions().len() as u32,
            sessions.session_count() as u64,
        )
    };

    let html = templates::dashboard(
        &uptime,
        active_clients,
        total_sessions,
        0, // bytes_rx - would come from metrics
        0, // bytes_tx
        &config.server.public_host,
        config.server.listen_addr.port(),
        &config.server.protocol,
        &config.network.subnet,
    );

    Html(html)
}

/// Result of a client action, from the query string of the redirect after it
#[derive(Deserialize, Default)]
struct ClientsQuery {
    revoked: Option<String>,
    error: Option<String>,
}

impl ClientsQuery {
    fn notice(&self) -> Option<templates::Notice> {
        use templates::Notice;
        if let Some(error) = &self.error {
            return Some(Notice::Error(match error.as_str() {
                "csrf" => "The form expired; nothing was changed. Please try again.",
                "invalid_id" => "That is not a valid client name; nothing was revoked.",
                "revoke_failed" => {
                    "Revocation FAILED: the revoked-clients list could not be written \
                     (see the server log). The client is NOT revoked."
                }
                _ => "The action failed.",
            }));
        }
        self.revoked
            .as_ref()
            .map(|_| Notice::Success("Client revoked; its sessions are disconnected shortly."))
    }
}

async fn clients_list(
    State(state): State<WebUiState>,
    axum::extract::Query(query): axum::extract::Query<ClientsQuery>,
) -> Html<String> {
    // In a real implementation, this would fetch from the database
    // For now, show empty list
    let clients: Vec<templates::ClientInfo> = vec![];

    // Generate CSRF token for forms
    let session_id = get_session_id_from_state(&state);
    let csrf_token = csrf::generate_token(&session_id);

    Html(templates::clients_list(
        &clients,
        &csrf_token,
        query.notice().as_ref(),
    ))
}

async fn new_client_form(State(state): State<WebUiState>) -> Html<String> {
    // Generate CSRF token for this session
    let session_id = get_session_id_from_state(&state);
    let csrf_token = csrf::generate_token(&session_id);
    Html(templates::new_client(&csrf_token))
}

#[derive(Deserialize)]
struct CreateClientForm {
    name: String,
    email: String,
    // Deserialized from the form but not yet applied to cert generation.
    #[allow(dead_code)]
    #[serde(default = "default_expires")]
    expires: u32,
    csrf_token: String,
}

fn default_expires() -> u32 {
    365
}

async fn create_client(
    State(state): State<WebUiState>,
    Form(form): Form<CreateClientForm>,
) -> Response {
    // Validate CSRF token
    let session_id = get_session_id_from_state(&state);
    if !csrf::validate_token(&session_id, &form.csrf_token) {
        return error_response(403, "Invalid CSRF token");
    }

    // The name becomes the certificate's Common Name, which revocation
    // matches exactly: reject a name rather than rewrite it
    let Some(name) = client_name_param(&form.name) else {
        return error_response(
            400,
            "Invalid client name: 1-64 characters, no surrounding spaces or control characters",
        );
    };
    let email = sanitize_email(&form.email);

    use corevpn_config::generator::ConfigGenerator;
    use corevpn_crypto::CertificateAuthority;

    // Load CA
    let ca_cert =
        match corevpn_config::generator::read_regular_file(&state.config.ca_cert_path(), 1 << 20) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("Failed to read CA cert: {}", e);
                return error_response(500, "Failed to read CA certificate");
            }
        };
    let ca_key =
        match corevpn_config::generator::read_regular_file(&state.config.ca_key_path(), 1 << 20) {
            Ok(k) => k,
            Err(e) => {
                tracing::error!("Failed to read CA key: {}", e);
                return error_response(500, "Failed to read CA key");
            }
        };

    let ca = match CertificateAuthority::from_pem(&ca_cert, &ca_key) {
        Ok(ca) => ca,
        Err(e) => {
            tracing::error!("Failed to load CA: {}", e);
            return error_response(500, "Failed to load CA");
        }
    };

    // Load tls-auth key
    let ta_key = match state.config.client_ta_key() {
        Ok(k) => k,
        Err(e) => {
            tracing::error!("Failed to read tls-auth key: {}", e);
            return error_response(500, "Failed to read tls-auth key");
        }
    };

    // Generate config
    let config = (*state.config).clone();
    let generator = ConfigGenerator::new(config, ca, ta_key);

    let (user, mail) = (name.clone(), email.clone());
    let generated =
        match blocking(move || generator.generate_client_config(&user, Some(&mail))).await {
            Ok(g) => g,
            Err(e) => {
                tracing::error!("Failed to generate config: {}", e);
                return error_response(500, "Failed to generate configuration");
            }
        };

    let filename = sanitize_filename_for_download(&generated.filename());
    let ovpn_content = generated.ovpn_content;

    // Show download page with auto-download and config preview
    let html = templates::client_download(&name, &filename, &ovpn_content);
    Html(html).into_response()
}

async fn download_client_config(
    State(state): State<WebUiState>,
    Path(id): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Response {
    if !csrf_valid(&state, &form.csrf_token) {
        return error_response(403, "Invalid or expired form: reload the page");
    }
    // Validate and sanitize path parameter
    // The exact certificate name (it is never used as a path)
    let Some(id) = client_name_param(&id) else {
        return error_response(400, "Invalid client ID");
    };

    use axum::http::header;
    use corevpn_config::generator::ConfigGenerator;
    use corevpn_crypto::CertificateAuthority;

    // Load CA
    let ca_cert =
        match corevpn_config::generator::read_regular_file(&state.config.ca_cert_path(), 1 << 20) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("Failed to read CA cert: {}", e);
                return error_response(500, "Failed to read CA certificate");
            }
        };
    let ca_key =
        match corevpn_config::generator::read_regular_file(&state.config.ca_key_path(), 1 << 20) {
            Ok(k) => k,
            Err(e) => {
                tracing::error!("Failed to read CA key: {}", e);
                return error_response(500, "Failed to read CA key");
            }
        };

    let ca = match CertificateAuthority::from_pem(&ca_cert, &ca_key) {
        Ok(ca) => ca,
        Err(e) => {
            tracing::error!("Failed to load CA: {}", e);
            return error_response(500, "Failed to load CA");
        }
    };

    let ta_key = match state.config.client_ta_key() {
        Ok(k) => k,
        Err(e) => {
            tracing::error!("Failed to read tls-auth key: {}", e);
            return error_response(500, "Failed to read tls-auth key");
        }
    };

    let config = (*state.config).clone();
    let generator = ConfigGenerator::new(config, ca, ta_key);

    let user = id.clone();
    let generated =
        match blocking(move || generator.generate_client_config(&user, Some(&user))).await {
            Ok(g) => g,
            Err(e) => {
                tracing::error!("Failed to generate config: {}", e);
                return error_response(500, "Failed to generate configuration");
            }
        };

    let filename = sanitize_filename_for_download(&generated.filename());
    let content = generated.ovpn_content;

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-openvpn-profile")
        .header(header::CONTENT_DISPOSITION, content_disposition(&filename))
        .body(content.into())
        .unwrap_or_else(|_| error_response(500, "Failed to build response"))
}

#[derive(Deserialize)]
struct RevokeClientForm {
    csrf_token: String,
}

/// A form carrying only its CSRF token (e.g. a config download)
#[derive(Deserialize)]
struct CsrfForm {
    csrf_token: String,
}

/// Whether `token` is a CSRF token issued to this web UI session
fn csrf_valid(state: &WebUiState, token: &str) -> bool {
    csrf::validate_token(&get_session_id_from_state(state), token)
}

async fn revoke_client(
    State(state): State<WebUiState>,
    Path(id): Path<String>,
    Form(form): Form<RevokeClientForm>,
) -> Redirect {
    revoke(state, id, form.csrf_token).await
}

/// Form on the clients page: revoke by the client's certificate name
#[derive(Deserialize)]
struct RevokeByNameForm {
    name: String,
    csrf_token: String,
}

async fn revoke_client_by_name(
    State(state): State<WebUiState>,
    Form(form): Form<RevokeByNameForm>,
) -> Redirect {
    revoke(state, form.name, form.csrf_token).await
}

async fn revoke(state: WebUiState, id: String, csrf_token: String) -> Redirect {
    // Validate CSRF token
    let session_id = get_session_id_from_state(&state);
    if !csrf::validate_token(&session_id, &csrf_token) {
        return Redirect::to("/admin/clients?error=csrf");
    }

    // Revoke exactly the certificate name: rewriting it (e.g. stripping
    // '@') would revoke a name no certificate carries.
    let Some(id) = client_name_param(&id) else {
        return Redirect::to("/admin/clients?error=invalid_id");
    };

    // Revoke every certificate issued to this client so far. VPN servers
    // re-read the list every few seconds, refuse those certificates and
    // drop connected sessions using them; a later reissue is valid.
    let path = state.config.revocation_list_path();
    let user = id.clone();
    let result =
        blocking(move || corevpn_config::RevocationList::update(&path, |list| list.revoke(&user)))
            .await;
    match result {
        Ok(_) => {
            tracing::info!("Revoked client certificates for {}", id);
            Redirect::to("/admin/clients?revoked=1")
        }
        Err(e) => {
            tracing::error!("Failed to revoke client {}: {}", id, e);
            Redirect::to("/admin/clients?error=revoke_failed")
        }
    }
}

/// Download mobile-optimized client config
async fn download_client_config_mobile(
    State(state): State<WebUiState>,
    Path(id): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Response {
    if !csrf_valid(&state, &form.csrf_token) {
        return error_response(403, "Invalid or expired form: reload the page");
    }
    // Validate and sanitize path parameter
    // The exact certificate name (it is never used as a path)
    let Some(id) = client_name_param(&id) else {
        return error_response(400, "Invalid client ID");
    };

    use axum::http::header;
    use corevpn_config::generator::ConfigGenerator;
    use corevpn_crypto::CertificateAuthority;

    // Load CA
    let ca_cert =
        match corevpn_config::generator::read_regular_file(&state.config.ca_cert_path(), 1 << 20) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("Failed to read CA cert: {}", e);
                return error_response(500, "Failed to read CA certificate");
            }
        };
    let ca_key =
        match corevpn_config::generator::read_regular_file(&state.config.ca_key_path(), 1 << 20) {
            Ok(k) => k,
            Err(e) => {
                tracing::error!("Failed to read CA key: {}", e);
                return error_response(500, "Failed to read CA key");
            }
        };

    let ca = match CertificateAuthority::from_pem(&ca_cert, &ca_key) {
        Ok(ca) => ca,
        Err(e) => {
            tracing::error!("Failed to load CA: {}", e);
            return error_response(500, "Failed to load CA");
        }
    };

    let ta_key = match state.config.client_ta_key() {
        Ok(k) => k,
        Err(e) => {
            tracing::error!("Failed to read tls-auth key: {}", e);
            return error_response(500, "Failed to read tls-auth key");
        }
    };

    let config = (*state.config).clone();
    let generator = ConfigGenerator::new(config, ca, ta_key);

    // Generate mobile-optimized config
    let user = id.clone();
    let generated =
        match blocking(move || generator.generate_mobile_config(&user, Some(&user))).await {
            Ok(g) => g,
            Err(e) => {
                tracing::error!("Failed to generate mobile config: {}", e);
                return error_response(500, "Failed to generate configuration");
            }
        };

    let safe_id = id.replace(['@', '.', ' '], "_");
    let filename = sanitize_filename_for_download(&format!("{}-mobile.ovpn", safe_id));
    let content = generated.ovpn_content;

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-openvpn-profile")
        .header(header::CONTENT_DISPOSITION, content_disposition(&filename))
        .body(content.into())
        .unwrap_or_else(|_| error_response(500, "Failed to build response"))
}

/// Quick generate form - simple one-field form for fast config generation
async fn quick_generate_form(State(state): State<WebUiState>) -> Html<String> {
    let session_id = get_session_id_from_state(&state);
    let csrf_token = csrf::generate_token(&session_id);
    Html(templates::quick_generate(&csrf_token))
}

/// Quick generate and immediate download
#[derive(Deserialize)]
struct QuickGenerateForm {
    name: String,
    #[serde(default)]
    mobile: bool,
    csrf_token: String,
}

async fn quick_generate_download(
    State(state): State<WebUiState>,
    Form(form): Form<QuickGenerateForm>,
) -> Response {
    // Validate CSRF token
    let session_id = get_session_id_from_state(&state);
    if !csrf::validate_token(&session_id, &form.csrf_token) {
        return error_response(403, "Invalid CSRF token");
    }

    use axum::http::header;
    use corevpn_config::generator::ConfigGenerator;
    use corevpn_crypto::CertificateAuthority;

    // Validate the name (used exactly as the certificate's Common Name)
    let Some(name) = client_name_param(&form.name) else {
        return error_response(
            400,
            "Invalid client name: 1-64 characters, no surrounding spaces or control characters",
        );
    };

    // Load CA
    let ca_cert =
        match corevpn_config::generator::read_regular_file(&state.config.ca_cert_path(), 1 << 20) {
            Ok(c) => c,
            Err(e) => {
                tracing::error!("Failed to read CA cert: {}", e);
                return error_response(500, "Failed to read CA certificate");
            }
        };
    let ca_key =
        match corevpn_config::generator::read_regular_file(&state.config.ca_key_path(), 1 << 20) {
            Ok(k) => k,
            Err(e) => {
                tracing::error!("Failed to read CA key: {}", e);
                return error_response(500, "Failed to read CA key");
            }
        };

    let ca = match CertificateAuthority::from_pem(&ca_cert, &ca_key) {
        Ok(ca) => ca,
        Err(e) => {
            tracing::error!("Failed to load CA: {}", e);
            return error_response(500, "Failed to load CA");
        }
    };

    let ta_key = match state.config.client_ta_key() {
        Ok(k) => k,
        Err(e) => {
            tracing::error!("Failed to read tls-auth key: {}", e);
            return error_response(500, "Failed to read tls-auth key");
        }
    };

    let config = (*state.config).clone();
    let generator = ConfigGenerator::new(config, ca, ta_key);

    // Generate config (mobile or standard)
    let (user, mobile) = (name.clone(), form.mobile);
    let generated = blocking(move || {
        if mobile {
            generator.generate_mobile_config(&user, None)
        } else {
            generator.generate_client_config(&user, None)
        }
    })
    .await;

    let generated = match generated {
        Ok(g) => g,
        Err(e) => {
            tracing::error!("Failed to generate config: {}", e);
            return error_response(500, "Failed to generate configuration");
        }
    };

    let filename = if form.mobile {
        let safe_name = name.replace(['@', '.', ' '], "_");
        sanitize_filename_for_download(&format!("{}-mobile.ovpn", safe_name))
    } else {
        sanitize_filename_for_download(&generated.filename())
    };
    let content = generated.ovpn_content;

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/x-openvpn-profile")
        .header(header::CONTENT_DISPOSITION, content_disposition(&filename))
        .body(content.into())
        .unwrap_or_else(|_| error_response(500, "Failed to build response"))
}

async fn sessions_list(State(state): State<WebUiState>) -> Html<String> {
    // Get active sessions from session manager
    let sessions = {
        let sm = state.session_manager.read();
        sm.active_sessions()
    };

    let session_infos: Vec<templates::SessionInfo> = sessions
        .iter()
        .map(|s| {
            // Format VPN address - prefer IPv4, fall back to IPv6
            let vpn_ip = s
                .vpn_address
                .and_then(|addr| {
                    addr.ipv4
                        .map(|ip| ip.to_string())
                        .or_else(|| addr.ipv6.map(|ip| ip.to_string()))
                })
                .unwrap_or_else(|| "-".to_string());

            templates::SessionInfo {
                id: s.id.to_string(),
                client_name: s
                    .user_id
                    .as_ref()
                    .map(|u| u.to_string())
                    .unwrap_or_else(|| "Unknown".to_string()),
                vpn_ip,
                real_ip: format!("{}:{}", s.client_ip, s.client_port),
                connected_at: s.created_at.format("%Y-%m-%d %H:%M").to_string(),
                data_usage: format_data_usage(s.bytes_rx, s.bytes_tx),
            }
        })
        .collect();

    // Generate CSRF token for forms
    let session_id = get_session_id_from_state(&state);
    let csrf_token = csrf::generate_token(&session_id);

    Html(templates::sessions_list(&session_infos, &csrf_token))
}

#[derive(Deserialize)]
struct DisconnectSessionForm {
    csrf_token: String,
}

async fn disconnect_session(
    State(state): State<WebUiState>,
    Path(id): Path<String>,
    Form(form): Form<DisconnectSessionForm>,
) -> Redirect {
    // Validate CSRF token
    let session_id = get_session_id_from_state(&state);
    if !csrf::validate_token(&session_id, &form.csrf_token) {
        return Redirect::to("/admin/sessions?error=csrf");
    }

    // Validate path parameter
    let id = sanitize_path_param(&id);
    if id.is_empty() {
        return Redirect::to("/admin/sessions?error=invalid_id");
    }

    use corevpn_core::SessionId;

    // Parse UUID and remove session
    if let Ok(uuid) = id.parse::<uuid::Uuid>() {
        let session_id = SessionId::from_bytes(*uuid.as_bytes());
        let sm = state.session_manager.read();
        sm.remove_session(&session_id);
    }

    Redirect::to("/admin/sessions")
}

#[derive(Deserialize)]
struct DisconnectAllForm {
    csrf_token: String,
}

async fn disconnect_all_sessions(
    State(state): State<WebUiState>,
    Form(form): Form<DisconnectAllForm>,
) -> Redirect {
    // Validate CSRF token
    let session_id = get_session_id_from_state(&state);
    if !csrf::validate_token(&session_id, &form.csrf_token) {
        return Redirect::to("/admin/sessions?error=csrf");
    }

    // Get all session IDs and remove them
    let session_ids: Vec<_> = {
        let sm = state.session_manager.read();
        sm.active_sessions().iter().map(|s| s.id).collect()
    };

    let sm = state.session_manager.read();
    for id in session_ids {
        sm.remove_session(&id);
    }

    Redirect::to("/admin/sessions")
}

async fn settings_page(State(state): State<WebUiState>) -> Html<String> {
    let config = &state.config;

    let (oauth_enabled, oauth_provider) = config
        .oauth
        .as_ref()
        .map(|o| (o.enabled, Some(o.provider.as_str())))
        .unwrap_or((false, None));

    // Generate CSRF token for forms
    let session_id = get_session_id_from_state(&state);
    let csrf_token = csrf::generate_token(&session_id);

    let html = templates::settings(
        &config.server.public_host,
        config.server.listen_addr.port(),
        &config.server.protocol,
        &config.network.subnet,
        config.server.max_clients,
        oauth_enabled,
        oauth_provider,
        &csrf_token,
    );

    Html(html)
}

async fn not_found() -> Html<String> {
    Html(templates::error_page(
        404,
        "The page you're looking for doesn't exist.",
    ))
}

// ============================================================================
// Helpers
// ============================================================================

fn error_response(status: u16, message: &str) -> Response {
    // Sanitize error message - don't expose internal details
    let safe_message = match status {
        500 => "An internal error occurred. Please try again later.",
        _ => message,
    };

    let html = templates::error_page(status, safe_message);
    let status_code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);

    (status_code, Html(html)).into_response()
}

// ============================================================================
// Security Helpers
// ============================================================================

/// Get session ID from state (simplified - uses a hash of config)
fn get_session_id_from_state(_state: &WebUiState) -> String {
    // In a real implementation, you'd use a proper session cookie
    // For now, use a simple identifier
    "default".to_string()
}

/// A Content-Disposition attachment header for a (sanitized) file name:
/// an ASCII `filename` for old clients and the exact name as RFC 6266/5987
/// `filename*` (UTF-8, percent-encoded), which browsers prefer
fn content_disposition(filename: &str) -> String {
    let ascii: String = filename
        .chars()
        .map(|c| if c.is_ascii() { c } else { '_' })
        .collect();
    format!(
        "attachment; filename=\"{}\"; filename*=UTF-8''{}",
        ascii,
        urlencoding::encode(filename)
    )
}

/// Sanitize filename for use in Content-Disposition header
fn sanitize_filename_for_download(filename: &str) -> String {
    // Remove path separators and control characters
    filename
        .chars()
        // (and quotes, which would end the Content-Disposition filename)
        .filter(|c| !matches!(c, '/' | '\\' | '"' | '\0'..='\x1f' | '\x7f'..='\u{9f}'))
        .collect::<String>()
        .trim()
        .to_string()
        .chars()
        .take(255) // Limit length
        .collect()
}

/// Run blocking work (file locks, fsync, key generation) on the blocking
/// thread pool instead of an async worker
async fn blocking<T: Send + 'static, E: std::fmt::Display + Send + 'static>(
    f: impl FnOnce() -> Result<T, E> + Send + 'static,
) -> Result<T, String> {
    match tokio::task::spawn_blocking(f).await {
        Ok(result) => result.map_err(|e| e.to_string()),
        Err(e) => Err(format!("task failed: {e}")),
    }
}

/// Validate a client name taken from the URL (already percent-decoded):
/// it is used verbatim as the certificate Common Name, never as a path.
/// Rejects empty, over-long, control-character and whitespace-padded names
/// instead of rewriting them, since a rewritten name would match no
/// certificate.
fn client_name_param(name: &str) -> Option<String> {
    corevpn_config::revocation::is_valid_client_name(name).then(|| name.to_string())
}

/// Sanitize email input
fn sanitize_email(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_alphanumeric() || matches!(c, '@' | '.' | '-' | '_' | '+'))
        .take(255)
        .collect()
}

/// Sanitize path parameter
fn sanitize_path_param(input: &str) -> String {
    // Remove path traversal attempts and control characters
    input
        .chars()
        .filter(|c| !matches!(c, '/' | '\\' | '.' | '\0'..='\x1f' | '\x7f'..='\u{9f}'))
        .take(64)
        .collect()
}

/// CSRF middleware - validate CSRF tokens on POST requests
async fn csrf_middleware(request: Request, next: Next) -> Response {
    // For GET requests, just pass through
    if request.method() == axum::http::Method::GET {
        return next.run(request).await;
    }

    // For POST requests, we would validate the CSRF token here
    // In a full implementation, this would check a token from the form against a session token
    // For now, we pass through since we have Basic Auth protection
    // TODO: Implement full CSRF token validation when session-based auth is added
    next.run(request).await
}

/// CSP middleware - add Content-Security-Policy headers
async fn csp_middleware(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;

    // Add strict CSP header
    let csp = "default-src 'self'; \
               script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://fonts.googleapis.com; \
               style-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://fonts.googleapis.com; \
               font-src 'self' https://fonts.gstatic.com; \
               img-src 'self' data:; \
               connect-src 'self'; \
               frame-ancestors 'none'; \
               base-uri 'self'; \
               form-action 'self'";

    if let Ok(header_value) = header::HeaderValue::from_str(csp) {
        response
            .headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, header_value);
    }

    // Add other security headers
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );

    response.headers_mut().insert(
        header::X_FRAME_OPTIONS,
        header::HeaderValue::from_static("DENY"),
    );

    response.headers_mut().insert(
        header::X_XSS_PROTECTION,
        header::HeaderValue::from_static("1; mode=block"),
    );

    response.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("strict-origin-when-cross-origin"),
    );

    response
}

fn format_data_usage(rx: u64, tx: u64) -> String {
    let total = rx + tx;
    format_bytes(total)
}

fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;

    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state(dir: &std::path::Path) -> WebUiState {
        let mut config = corevpn_config::ServerConfig::default_config("vpn.example.com");
        config.server.data_dir = dir.to_path_buf();
        WebUiState::new(
            config,
            corevpn_core::SessionManager::new(4, chrono::Duration::seconds(60)),
        )
    }

    #[tokio::test]
    async fn downloads_need_a_csrf_token() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path());
        for mobile in [false, true] {
            let form = Form(CsrfForm {
                csrf_token: "forged".to_string(),
            });
            let path = Path("alice".to_string());
            let response = if mobile {
                download_client_config_mobile(State(state.clone()), path, form).await
            } else {
                download_client_config(State(state.clone()), path, form).await
            };
            assert_eq!(response.status(), 403, "mobile: {mobile}");
        }
        // A token from the page passes the check (and fails later, as
        // there is no CA here)
        let token = csrf::generate_token(&get_session_id_from_state(&state));
        let response = download_client_config(
            State(state),
            Path("alice".to_string()),
            Form(CsrfForm { csrf_token: token }),
        )
        .await;
        assert_eq!(response.status(), 500);
    }

    #[test]
    fn download_names_keep_non_ascii_characters() {
        assert_eq!(
            super::content_disposition("jürgen_example_com.ovpn"),
            "attachment; filename=\"j_rgen_example_com.ovpn\"; \
             filename*=UTF-8''j%C3%BCrgen_example_com.ovpn"
        );
    }

    #[test]
    fn the_router_builds() {
        // axum rejects malformed routes (e.g. 0.7-style `:id` captures) by
        // panicking when the router is built, i.e. at web UI startup
        let config = corevpn_config::ServerConfig::default_config("vpn.example.com");
        let sessions = corevpn_core::SessionManager::new(8, chrono::Duration::hours(1));
        let _ = super::create_router(super::WebUiState::new(config, sessions));
    }

    #[test]
    fn the_clients_page_offers_revocation() {
        let page = super::templates::clients_list(&[], "token<1>", None);
        assert!(page.contains(r#"action="/admin/clients/revoke""#));
        assert!(page.contains(r#"name="csrf_token" value="token&lt;1&gt;""#));
    }

    #[test]
    fn a_failed_revoke_is_reported() {
        use super::{ClientsQuery, templates::Notice};
        let query = |revoked: Option<&str>, error: Option<&str>| ClientsQuery {
            revoked: revoked.map(String::from),
            error: error.map(String::from),
        };
        assert!(matches!(
            query(None, Some("revoke_failed")).notice(),
            Some(Notice::Error(text)) if text.contains("NOT revoked")
        ));
        assert!(matches!(
            query(Some("1"), None).notice(),
            Some(Notice::Success(_))
        ));
        assert!(query(None, None).notice().is_none());
    }

    #[test]
    fn client_name_param_keeps_the_exact_name() {
        assert_eq!(
            super::client_name_param("alice@example.com").as_deref(),
            Some("alice@example.com")
        );
        assert_eq!(
            super::client_name_param("john.doe").as_deref(),
            Some("john.doe")
        );
        assert_eq!(super::client_name_param(" bob "), None);
        assert_eq!(super::client_name_param(""), None);
        assert_eq!(super::client_name_param("a\nb"), None);
        assert_eq!(super::client_name_param(&"x".repeat(65)), None);
    }
}

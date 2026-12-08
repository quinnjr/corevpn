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
        // (each browser's own session, for its forms' CSRF tokens: set only
        // once signed in, as this runs inside the login check)
        .layer(middleware::from_fn(csrf::session_middleware))
        .layer(middleware::from_fn(auth::require_auth))
        .with_state(state);

    // Combine with fallback (fallback doesn't need auth)
    // (a health check for probes, which cannot sign in: says only that the
    // web UI answers)
    Router::new()
        .route("/health", get(health))
        .merge(admin_routes)
        .fallback(not_found)
        // (the security headers on every response: the 404 page's and the
        // health check's too, outside the login)
        .layer(middleware::from_fn(csp_middleware))
}

async fn health() -> &'static str {
    "ok"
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

/// The notice for a form whose CSRF token was refused
const FORM_EXPIRED: &str = "The form expired (e.g. the web UI restarted, or another page \
                            signed in this browser anew); nothing was changed. Reload the \
                            page and try again.";

/// The sessions page's query: the outcome of a disconnect it redirects from
#[derive(Deserialize)]
struct SessionsQuery {
    error: Option<String>,
}

impl SessionsQuery {
    fn notice(&self) -> Option<templates::Notice> {
        use templates::Notice;
        self.error.as_deref().map(|error| {
            Notice::Error(match error {
                "csrf" => FORM_EXPIRED,
                "invalid_id" => "That is not a valid session; nothing was disconnected.",
                _ => "The action failed.",
            })
        })
    }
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
                "csrf" => FORM_EXPIRED,
                "invalid_id" => "That is not a valid client name; nothing was revoked.",
                "revoke_failed" => {
                    "Revocation FAILED: the revoked-clients list could not be written \
                     (see the server log). The client is NOT revoked."
                }
                "revoke_denied" => {
                    "Revocation FAILED: the web UI's user cannot open the revoked-clients \
                     list's lock file (e.g. one an older install left another user's): see \
                     the server log for its path, then give it to the web UI's user or \
                     remove it. The client is NOT revoked."
                }
                "revoke_not_lock" => {
                    "Revocation FAILED: the revoked-clients list's lock file holds data (e.g. \
                     another list named as its lock): see the server log for its path, and \
                     name the lists so neither is the other's lock. The client is NOT \
                     revoked."
                }
                "revoke_queued" => {
                    "Revocation FAILED: the web UI was busy with its other uses of the \
                     revoked-clients list throughout (e.g. many issues at once, or a read \
                     slow on its mount): try again shortly, and see the server log if it \
                     persists. The client is NOT revoked."
                }
                "revoke_bad_lock" => {
                    "Revocation FAILED: the revoked-clients list's lock file is a link, has \
                     other names, or is no regular file: see the server log for its path, \
                     and remove it (it is made afresh). The client is NOT revoked."
                }
                "revoke_changing" => {
                    "Revocation FAILED: the revoked-clients list's lock file kept being \
                     replaced (e.g. a stale lock cleared during an upgrade). The client is \
                     NOT revoked: try again shortly."
                }
                "revoke_locked" => {
                    "Revocation FAILED: another process (e.g. a revoke still running) \
                     holds the revoked-clients list's lock. The client is NOT revoked: \
                     try again shortly."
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
    axum::Extension(session): axum::Extension<csrf::SessionId>,
    axum::extract::Query(query): axum::extract::Query<ClientsQuery>,
) -> Html<String> {
    // In a real implementation, this would fetch from the database
    // For now, show empty list
    let clients: Vec<templates::ClientInfo> = vec![];

    // Generate CSRF token for forms
    let session_id = session.0.clone();
    let csrf_token = csrf::generate_token(&session_id);

    Html(templates::clients_list(
        &clients,
        &csrf_token,
        query.notice().as_ref(),
    ))
}

async fn new_client_form(
    axum::Extension(session): axum::Extension<csrf::SessionId>,
) -> Html<String> {
    // Generate CSRF token for this session
    let session_id = session.0.clone();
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
    axum::Extension(session): axum::Extension<csrf::SessionId>,
    Form(form): Form<CreateClientForm>,
) -> Response {
    // Validate CSRF token
    let session_id = session.0.clone();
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

    // Load the CA and tls-auth key
    let generator = match load_generator(&state).await {
        Ok(g) => g,
        Err(response) => return *response,
    };

    let (user, mail) = (name.clone(), email.clone());
    let generated = match issue("Failed to generate config", move || {
        generator.generate_client_config(&user, Some(&mail))
    })
    .await
    {
        Ok(g) => g,
        Err(response) => return *response,
    };

    let filename = sanitize_filename_for_download(&generated.filename());
    let ovpn_content = generated.ovpn_content;

    // Show download page with auto-download and config preview
    let html = templates::client_download(&name, &filename, &ovpn_content);
    Html(html).into_response()
}

async fn download_client_config(
    State(state): State<WebUiState>,
    axum::Extension(session): axum::Extension<csrf::SessionId>,
    Path(id): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Response {
    if !csrf_valid(&session, &form.csrf_token) {
        return error_response(403, "Invalid or expired form: reload the page");
    }
    // Validate and sanitize path parameter
    // The exact certificate name (it is never used as a path)
    let Some(id) = client_name_param(&id) else {
        return error_response(400, "Invalid client ID");
    };

    use axum::http::header;

    // Load the CA and tls-auth key
    let generator = match load_generator(&state).await {
        Ok(g) => g,
        Err(response) => return *response,
    };

    let user = id.clone();
    let generated = match issue("Failed to generate config", move || {
        generator.generate_client_config(&user, Some(&user))
    })
    .await
    {
        Ok(g) => g,
        Err(response) => return *response,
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
fn csrf_valid(session: &csrf::SessionId, token: &str) -> bool {
    csrf::validate_token(&session.0, token)
}

async fn revoke_client(
    State(state): State<WebUiState>,
    axum::Extension(session): axum::Extension<csrf::SessionId>,
    Path(id): Path<String>,
    Form(form): Form<RevokeClientForm>,
) -> Redirect {
    revoke(state, session, id, form.csrf_token).await
}

/// Form on the clients page: revoke by the client's certificate name
#[derive(Deserialize)]
struct RevokeByNameForm {
    name: String,
    csrf_token: String,
}

async fn revoke_client_by_name(
    State(state): State<WebUiState>,
    axum::Extension(session): axum::Extension<csrf::SessionId>,
    Form(form): Form<RevokeByNameForm>,
) -> Redirect {
    revoke(state, session, form.name, form.csrf_token).await
}

async fn revoke(
    state: WebUiState,
    session: csrf::SessionId,
    id: String,
    csrf_token: String,
) -> Redirect {
    // Validate CSRF token
    let session_id = session.0.clone();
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
    // (the failure's kind kept before `blocking` makes it text)
    let result = blocking(move || {
        Ok::<_, std::convert::Infallible>(
            corevpn_config::RevocationList::update(&path, |list| list.revoke(&user))
                .map_err(|e| (revoke_failure(&e), e.to_string())),
        )
    })
    .await;
    match result {
        Ok(Ok(_)) => {
            tracing::info!("Revoked client certificates for {}", id);
            Redirect::to("/admin/clients?revoked=1")
        }
        Ok(Err((kind, e))) => {
            tracing::error!("Failed to revoke client {}: {}", id, e);
            Redirect::to(&format!("/admin/clients?error={kind}"))
        }
        Err(e) => {
            tracing::error!("Failed to revoke client {}: {}", id, e);
            Redirect::to("/admin/clients?error=revoke_failed")
        }
    }
}

/// The notice for a revocation that failed with `e`: a lock another
/// process holds is one to try again, never taken for a list that could
/// not be written
fn revoke_failure(e: &corevpn_config::ConfigError) -> &'static str {
    if corevpn_config::RevocationList::lock_denied(e) {
        "revoke_denied"
    } else if corevpn_config::RevocationList::lock_holds_data(e) {
        "revoke_not_lock"
    } else if corevpn_config::RevocationList::lock_is_bad(e) {
        "revoke_bad_lock"
    } else if corevpn_config::RevocationList::kept_changing(e) {
        "revoke_changing"
    } else if corevpn_config::RevocationList::queued_here(e) {
        "revoke_queued"
    } else if corevpn_config::RevocationList::held_by_another(e) {
        "revoke_locked"
    } else {
        "revoke_failed"
    }
}

/// Download mobile-optimized client config
async fn download_client_config_mobile(
    State(state): State<WebUiState>,
    axum::Extension(session): axum::Extension<csrf::SessionId>,
    Path(id): Path<String>,
    Form(form): Form<CsrfForm>,
) -> Response {
    if !csrf_valid(&session, &form.csrf_token) {
        return error_response(403, "Invalid or expired form: reload the page");
    }
    // Validate and sanitize path parameter
    // The exact certificate name (it is never used as a path)
    let Some(id) = client_name_param(&id) else {
        return error_response(400, "Invalid client ID");
    };

    use axum::http::header;

    // Load the CA and tls-auth key
    let generator = match load_generator(&state).await {
        Ok(g) => g,
        Err(response) => return *response,
    };

    // Generate mobile-optimized config
    let user = id.clone();
    let generated = match issue("Failed to generate mobile config", move || {
        generator.generate_mobile_config(&user, Some(&user))
    })
    .await
    {
        Ok(g) => g,
        Err(response) => return *response,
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
async fn quick_generate_form(
    axum::Extension(session): axum::Extension<csrf::SessionId>,
) -> Html<String> {
    let session_id = session.0.clone();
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
    axum::Extension(session): axum::Extension<csrf::SessionId>,
    Form(form): Form<QuickGenerateForm>,
) -> Response {
    // Validate CSRF token
    let session_id = session.0.clone();
    if !csrf::validate_token(&session_id, &form.csrf_token) {
        return error_response(403, "Invalid CSRF token");
    }

    use axum::http::header;

    // Validate the name (used exactly as the certificate's Common Name)
    let Some(name) = client_name_param(&form.name) else {
        return error_response(
            400,
            "Invalid client name: 1-64 characters, no surrounding spaces or control characters",
        );
    };

    // Load the CA and tls-auth key
    let generator = match load_generator(&state).await {
        Ok(g) => g,
        Err(response) => return *response,
    };

    // Generate config (mobile or standard)
    let (user, mobile) = (name.clone(), form.mobile);
    let generated = match issue("Failed to generate config", move || {
        if mobile {
            generator.generate_mobile_config(&user, None)
        } else {
            generator.generate_client_config(&user, None)
        }
    })
    .await
    {
        Ok(g) => g,
        Err(response) => return *response,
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

async fn sessions_list(
    State(state): State<WebUiState>,
    axum::Extension(session): axum::Extension<csrf::SessionId>,
    axum::extract::Query(query): axum::extract::Query<SessionsQuery>,
) -> Html<String> {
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
    let session_id = session.0.clone();
    let csrf_token = csrf::generate_token(&session_id);

    Html(templates::sessions_list(
        &session_infos,
        &csrf_token,
        query.notice().as_ref(),
    ))
}

#[derive(Deserialize)]
struct DisconnectSessionForm {
    csrf_token: String,
}

async fn disconnect_session(
    State(state): State<WebUiState>,
    axum::Extension(session): axum::Extension<csrf::SessionId>,
    Path(id): Path<String>,
    Form(form): Form<DisconnectSessionForm>,
) -> Redirect {
    // Validate CSRF token
    let session_id = session.0.clone();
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
    axum::Extension(session): axum::Extension<csrf::SessionId>,
    Form(form): Form<DisconnectAllForm>,
) -> Redirect {
    // Validate CSRF token
    let session_id = session.0.clone();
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

async fn settings_page(
    State(state): State<WebUiState>,
    axum::Extension(session): axum::Extension<csrf::SessionId>,
) -> Html<String> {
    let config = &state.config;

    let (oauth_enabled, oauth_provider) = config
        .oauth
        .as_ref()
        .map(|o| (o.enabled, Some(o.provider.as_str())))
        .unwrap_or((false, None));

    // Generate CSRF token for forms
    let session_id = session.0.clone();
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

async fn not_found() -> (StatusCode, Html<String>) {
    // (told as 404, never 200: a probe of a page that is not there fails)
    (
        StatusCode::NOT_FOUND,
        Html(templates::error_page(
            404,
            "The page you're looking for doesn't exist.",
        )),
    )
}

// ============================================================================
// Helpers
// ============================================================================

/// Issues a client config with `f` off the async workers; a failure
/// logged as `what` and answered as [`generation_failure`] says
async fn issue(
    what: &'static str,
    f: impl FnOnce() -> corevpn_config::Result<corevpn_config::generator::GeneratedConfig>
    + Send
    + 'static,
) -> Result<corevpn_config::generator::GeneratedConfig, Box<Response>> {
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(generated)) => Ok(generated),
        Ok(Err(e)) => {
            tracing::error!("{what}: {e}");
            let (status, said) = generation_failure(&e);
            Err(Box::new(error_response(status, said)))
        }
        Err(e) => {
            tracing::error!("{what}: task failed: {e}");
            Err(Box::new(error_response(
                500,
                "Failed to generate configuration",
            )))
        }
    }
}

/// What the admin is told of `e`, a client config not issued: the
/// revocation list's lock another process holds (a revocation in progress,
/// or a stuck holder of its `.lock` file) says so, to retry (a 500's
/// message is never shown)
fn generation_failure(e: &corevpn_config::ConfigError) -> (u16, &'static str) {
    if corevpn_config::RevocationList::lock_holds_data(e) {
        (
            503,
            "The revocation list's lock file holds data (e.g. another list named as its \
             lock), so nothing is issued: see the server log for its path, and name the \
             lists so neither is the other's lock",
        )
    } else if corevpn_config::RevocationList::lock_is_bad(e) {
        (
            503,
            "The revocation list's lock file is a link, has other names, or is no \
             regular file, so nothing is issued: see the server log for its path, and \
             remove it (it is made afresh)",
        )
    } else if corevpn_config::RevocationList::queued_here(e) {
        (
            503,
            "The web UI was busy with its other uses of the revocation list throughout \
             (e.g. many issues at once, or a read slow on its mount), so nothing is \
             issued: try again shortly, and see the server log if it persists",
        )
    } else if corevpn_config::RevocationList::kept_changing(e) {
        (
            503,
            "The revocation list's lock file kept being replaced (e.g. a stale lock \
             cleared during an upgrade): try again shortly",
        )
    } else if corevpn_config::RevocationList::held_by_another(e) {
        (
            503,
            "The revocation list is locked by another process (a revocation in progress, \
             or a stuck holder of its .lock file): try again shortly",
        )
    } else {
        (500, "Failed to generate configuration")
    }
}

/// What the admin is told of `e`, a tls-auth key the web UI cannot issue
/// with: a key changed since it was first read, which no permission fixes,
/// says what does (a 500's message is never shown)
fn ta_key_failure(e: &std::io::Error) -> (u16, &'static str) {
    if corevpn_config::server::is_tls_auth_key_changed(e) {
        (
            503,
            "The tls-auth key changed since the web UI first read it: restart the VPN \
             server, then the web UI",
        )
    } else {
        (500, "Failed to read tls-auth key")
    }
}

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

/// The CA, its key and the tls-auth key, read off the async runtime (a
/// slow read, e.g. of a stalled NFS mount, never holds up other requests),
/// as a config generator
async fn load_generator(
    state: &WebUiState,
) -> Result<corevpn_config::generator::ConfigGenerator, Box<Response>> {
    use corevpn_config::generator::{ConfigGenerator, read_regular_file, read_secret_file};
    let config = state.config.clone();
    let loaded = tokio::task::spawn_blocking(
        move || -> Result<ConfigGenerator, (u16, &'static str, String)> {
            let ca_cert = read_regular_file(&config.ca_cert_path(), 1 << 20)
                .map_err(|e| (500, "Failed to read CA certificate", e.to_string()))?;
            let ca_key = read_secret_file(&config.ca_key_path(), 1 << 20)
                .map_err(|e| (500, "Failed to read CA key", e.to_string()))?;
            let ca = corevpn_crypto::CertificateAuthority::from_pem(&ca_cert, &ca_key)
                .map_err(|e| (500, "Failed to load CA", e.to_string()))?;
            let ta_key = config.client_ta_key().map_err(|e| {
                let (status, what) = ta_key_failure(&e);
                (status, what, e.to_string())
            })?;
            Ok(ConfigGenerator::new((*config).clone(), ca, ta_key))
        },
    )
    .await;
    match loaded {
        Ok(Ok(generator)) => Ok(generator),
        Ok(Err((status, what, e))) => {
            tracing::error!("{what}: {e}");
            Err(Box::new(error_response(status, what)))
        }
        Err(e) => {
            tracing::error!("Failed to load CA: task failed: {e}");
            Err(Box::new(error_response(500, "Failed to load CA")))
        }
    }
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

    #[test]
    fn a_held_revocation_lock_says_to_try_again() {
        let held = corevpn_config::ConfigError::IoError(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "locked by another process",
        ));
        let (status, said) = generation_failure(&held);
        assert_eq!(status, 503);
        assert!(said.contains("try again"), "{said}");
        let other = corevpn_config::ConfigError::ValidationError("x".into());
        assert_eq!(generation_failure(&other).0, 500);
    }

    #[test]
    fn a_changed_tls_auth_key_says_what_to_do() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = corevpn_config::ServerConfig::default_config("vpn.example.com");
        config.server.data_dir = dir.path().to_path_buf();
        config.security.tls_auth = true;
        let key = |_| {
            corevpn_crypto::cert::format_static_key(&corevpn_crypto::cert::generate_static_key())
        };
        std::fs::write(config.ta_key_path(), key(1)).unwrap();
        assert!(config.client_ta_key().unwrap().is_some());
        std::fs::write(config.ta_key_path(), key(2)).unwrap();
        let (status, said) = ta_key_failure(&config.client_ta_key().unwrap_err());
        assert_eq!(status, 503);
        assert!(said.contains("restart the VPN server"), "{said}");
        let (status, _) =
            ta_key_failure(&std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert_eq!(status, 500);
    }

    #[tokio::test]
    async fn a_refused_disconnect_is_told_on_the_sessions_page() {
        let dir = tempfile::tempdir().unwrap();
        let page = |error: Option<&str>| {
            sessions_list(
                State(test_state(dir.path())),
                axum::Extension(csrf::SessionId("test-session".into())),
                axum::extract::Query(SessionsQuery {
                    error: error.map(str::to_string),
                }),
            )
        };
        assert!(page(Some("csrf")).await.0.contains("The form expired"));
        assert!(
            page(Some("invalid_id"))
                .await
                .0
                .contains("not a valid session")
        );
        assert!(!page(None).await.0.contains("role=\"status\""));
    }

    #[tokio::test]
    async fn every_post_refuses_a_forged_csrf_token() {
        let session = csrf::SessionId("test-session".into());
        // (each POST handler checks its form's token itself: there is no
        // middleware doing it for them)
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path());
        let forged = || "forged".to_string();
        let csrf_refused = |r: Response| {
            r.status() == 403
                || r.headers()
                    .get(axum::http::header::LOCATION)
                    .is_some_and(|l| l.to_str().unwrap().contains("error=csrf"))
        };
        let created = create_client(
            State(state.clone()),
            axum::Extension(session.clone()),
            Form(CreateClientForm {
                name: "alice".into(),
                email: "alice@example.com".into(),
                expires: 90,
                csrf_token: forged(),
            }),
        )
        .await;
        assert!(csrf_refused(created), "create");
        let quick = quick_generate_download(
            State(state.clone()),
            axum::Extension(session.clone()),
            Form(QuickGenerateForm {
                name: "alice".into(),
                mobile: false,
                csrf_token: forged(),
            }),
        )
        .await;
        assert!(csrf_refused(quick), "quick generate");
        let revoked = revoke_client(
            State(state.clone()),
            axum::Extension(session.clone()),
            Path("alice".into()),
            Form(RevokeClientForm {
                csrf_token: forged(),
            }),
        )
        .await;
        assert!(csrf_refused(revoked.into_response()), "revoke");
        let by_name = revoke_client_by_name(
            State(state.clone()),
            axum::Extension(session.clone()),
            Form(RevokeByNameForm {
                name: "alice".into(),
                csrf_token: forged(),
            }),
        )
        .await;
        assert!(csrf_refused(by_name.into_response()), "revoke by name");
        let one = disconnect_session(
            State(state.clone()),
            axum::Extension(session.clone()),
            Path("x".into()),
            Form(DisconnectSessionForm {
                csrf_token: forged(),
            }),
        )
        .await;
        assert!(csrf_refused(one.into_response()), "disconnect");
        let all = disconnect_all_sessions(
            State(state),
            axum::Extension(session.clone()),
            Form(DisconnectAllForm {
                csrf_token: forged(),
            }),
        )
        .await;
        assert!(csrf_refused(all.into_response()), "disconnect all");
    }

    #[tokio::test]
    async fn downloads_need_a_csrf_token() {
        let session = csrf::SessionId("test-session".into());
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path());
        for mobile in [false, true] {
            let form = Form(CsrfForm {
                csrf_token: "forged".to_string(),
            });
            let path = Path("alice".to_string());
            let response = if mobile {
                download_client_config_mobile(
                    State(state.clone()),
                    axum::Extension(session.clone()),
                    path,
                    form,
                )
                .await
            } else {
                download_client_config(
                    State(state.clone()),
                    axum::Extension(session.clone()),
                    path,
                    form,
                )
                .await
            };
            assert_eq!(response.status(), 403, "mobile: {mobile}");
        }
        // A token from the page passes the check (and fails later, as
        // there is no CA here)
        let token = csrf::generate_token(&session.0);
        let response = download_client_config(
            State(state),
            axum::Extension(session.clone()),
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

    #[tokio::test]
    async fn health_answers_without_a_login_and_nothing_else_does() {
        use tower::ServiceExt as _;
        let config = corevpn_config::ServerConfig::default_config("vpn.example.com");
        let sessions = corevpn_core::SessionManager::new(8, chrono::Duration::hours(1));
        let router = super::create_router(super::WebUiState::new(config, sessions));
        let get = |uri: &str| {
            axum::http::Request::builder()
                .uri(uri)
                .body(axum::body::Body::empty())
                .unwrap()
        };
        let health = router.clone().oneshot(get("/health")).await.unwrap();
        assert_eq!(health.status(), 200);
        let body = axum::body::to_bytes(health.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(&body[..], b"ok");
        let missing = router.clone().oneshot(get("/nonexistent")).await.unwrap();
        assert_eq!(missing.status(), 404);
        // (every response with its security headers, outside the login too)
        for uri in ["/health", "/nonexistent", "/admin"] {
            let response = router.clone().oneshot(get(uri)).await.unwrap();
            let csp = response
                .headers()
                .get(axum::http::header::CONTENT_SECURITY_POLICY);
            assert!(
                csp.is_some_and(|v| v.to_str().unwrap().contains("frame-ancestors 'none'")),
                "{uri}"
            );
        }
        // (no credentials: 401 with a password set; none set, 503 with no
        // Basic-auth challenge, as no login could pass)
        // (as the environment has it: none set, or one the web UI refuses, e.g.
        // empty or published, is unusable)
        let unusable = super::super::auth::auth_problem().is_some();
        for uri in ["/admin", "/admin/clients", "/"] {
            let page = router.clone().oneshot(get(uri)).await.unwrap();
            // (no session for one not signed in)
            assert!(
                !page.headers().contains_key(axum::http::header::SET_COOKIE),
                "{uri}"
            );
            assert_eq!(page.status(), if unusable { 503 } else { 401 }, "{uri}");
            assert_eq!(
                page.headers()
                    .contains_key(axum::http::header::WWW_AUTHENTICATE),
                !unusable,
                "{uri}"
            );
        }
        // (saying why, here none being set)
        if unusable {
            let page = router.clone().oneshot(get("/admin")).await.unwrap();
            let body = axum::body::to_bytes(page.into_body(), 64 * 1024)
                .await
                .unwrap();
            let body = String::from_utf8_lossy(&body);
            // (the reason in the log, never told to the client)
            assert_eq!(body, super::super::auth::SIGN_IN_UNAVAILABLE);
            assert!(!body.contains("Admin password"), "{body}");
        }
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
            query(None, Some("revoke_locked")).notice(),
            Some(Notice::Error(text)) if text.contains("NOT revoked") && text.contains("try again")
        ));
        // (a held lock: one to try again; any other failure: not written)
        assert_eq!(
            super::revoke_failure(&corevpn_config::ConfigError::IoError(
                std::io::ErrorKind::WouldBlock.into()
            )),
            "revoke_locked"
        );
        assert_eq!(
            super::revoke_failure(&corevpn_config::ConfigError::IoError(
                std::io::ErrorKind::StorageFull.into()
            )),
            "revoke_failed"
        );
        // (a lock file this user cannot open: said so, never "not written")
        assert_eq!(
            super::revoke_failure(&corevpn_config::ConfigError::IoError(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                corevpn_config::revocation::LockDenied("x".into()),
            ))),
            "revoke_denied"
        );
        // (another refusal, e.g. the list unreadable: never the lock's)
        assert_eq!(
            super::revoke_failure(&corevpn_config::ConfigError::IoError(
                std::io::ErrorKind::PermissionDenied.into()
            )),
            "revoke_failed"
        );
        assert!(matches!(
            query(None, Some("revoke_denied")).notice(),
            Some(Notice::Error(text)) if text.contains("NOT revoked") && text.contains("lock file")
        ));
        // (a lock file holding data, e.g. another list: said so, in both)
        let data = corevpn_config::ConfigError::IoError(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            corevpn_config::revocation::NotALock("x holds data".into()),
        ));
        assert_eq!(super::revoke_failure(&data), "revoke_not_lock");
        assert!(matches!(
            query(None, Some("revoke_not_lock")).notice(),
            Some(Notice::Error(text)) if text.contains("NOT revoked") && text.contains("holds data")
        ));
        assert_eq!(super::generation_failure(&data).0, 503);
        // (a lock file refused for what it is: said so, in both)
        let bad = corevpn_config::ConfigError::IoError(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            corevpn_config::revocation::BadLock("x has other names".into()),
        ));
        assert_eq!(super::revoke_failure(&bad), "revoke_bad_lock");
        assert!(matches!(
            query(None, Some("revoke_bad_lock")).notice(),
            Some(Notice::Error(text)) if text.contains("NOT revoked") && text.contains("remove it")
        ));
        assert_eq!(super::generation_failure(&bad).0, 503);
        // (this process's own uses holding the list: said so, never another
        // process blamed)
        let queued = corevpn_config::ConfigError::IoError(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            corevpn_config::revocation::QueuedHere("x was never tried".into()),
        ));
        assert_eq!(super::revoke_failure(&queued), "revoke_queued");
        assert!(matches!(
            query(None, Some("revoke_queued")).notice(),
            Some(Notice::Error(text)) if text.contains("NOT revoked") && !text.contains("another process")
        ));
        let (status, said) = super::generation_failure(&queued);
        assert_eq!(status, 503);
        assert!(!said.contains("another process"), "{said}");
        // (a lock file that kept changing: no holder, said so)
        let changing = corevpn_config::ConfigError::IoError(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            corevpn_config::revocation::KeptChanging("x kept changing".into()),
        ));
        assert_eq!(super::revoke_failure(&changing), "revoke_changing");
        assert!(matches!(
            query(None, Some("revoke_changing")).notice(),
            Some(Notice::Error(text)) if text.contains("NOT revoked") && text.contains("replaced")
        ));
        let (status, text) = super::generation_failure(&changing);
        assert_eq!(status, 503);
        assert!(text.contains("replaced"), "{text}");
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

//! Web UI Routes
//!
//! HTTP handlers for the admin web interface.
//! Every route is protected by HTTP Basic Authentication except `/health`,
//! the pages' own stylesheet and script (`/static/app.css`, `/static/app.js`)
//! and the 404 page, which hold nothing of the server's.

use axum::{
    Router,
    extract::{Form, State},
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
        // (no per-client routes: the web UI keeps no record of the clients
        // it issued, so it lists none; revoked by name, issued anew by
        // Quick Generate)
        .route("/admin/clients/revoke", post(revoke_client_by_name))
        .route("/admin/clients/quick-generate", get(quick_generate_form))
        .route(
            "/admin/clients/quick-generate",
            post(quick_generate_download),
        )
        // Sessions
        .route("/admin/sessions", get(sessions_list))
        .route("/admin/sessions/", get(sessions_list))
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
        // (the pages' own stylesheet and script, none from a CDN: outside
        // the login, as the 404 page, served to anyone, uses them too)
        .route("/static/app.css", get(app_css))
        .route("/static/app.js", get(app_js))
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

    let html = templates::dashboard(
        &uptime,
        &config.server.public_host,
        config.server.listen_addr.port(),
        &config.server.protocol,
        &config.network.subnet,
    );

    Html(html)
}

/// Why a form came back whose page was opened over plain HTTP and posted
/// over HTTPS: each has its own session cookie
pub(crate) const COOKIE_SWITCHED: &str = "Nothing was changed: this form's page was opened over \
                                          plain HTTP and the form sent over HTTPS, each with its \
                                          own session cookie. Open the form's page again, over \
                                          the address you use now, and fill it in again.";

/// Why a form posted without the browser's session cookie came back
pub(crate) const COOKIE_NOT_SENT: &str = "Nothing was changed: this browser did not send the \
    web UI's session cookie with the form (e.g. cookies blocked for this site, or a Secure \
    cookie, as --secure-cookie always sets, or as auto sets on a page opened over HTTPS, \
    reached over plain HTTP). Fill the form in again; if this repeats, allow the cookie or \
    reach the web UI over HTTPS.";

/// Why a Quick Generate form sent again for its client, its Mobile
/// optimized box changed, issued nothing
const QUICK_OTHER_VARIANT: &str = "This Quick Generate form already downloaded this client's \
     config with the Mobile optimized box set the other way. Nothing was issued: one form never \
     issues a second certificate for a client. Use the config downloaded, or give this device a \
     name of its own.";

/// Why a form posted with the session cookie of an older web UI (before
/// its HTTPS cookie was renamed) came back
pub(crate) const COOKIE_RENAMED: &str = "Nothing was changed: this form's page was opened before \
     the web UI was upgraded, whose session cookie has a new name. Open the form's page again \
     and fill it in again.";

/// Why a form posted without the browser's session cookie came back under
/// `--secure-cookie always`, its request saying nothing of HTTPS
pub(crate) const COOKIE_SECURE_ONLY: &str = "Nothing was changed: this browser did not send the \
     web UI's session cookie with the form. The web UI sets it Secure (--secure-cookie always), \
     and a browser on plain HTTP never keeps a Secure cookie: reach the web UI over HTTPS (or \
     set COREVPN_WEB_SECURE_COOKIE=auto), then fill the form in again. Over HTTPS already: \
     allow cookies for this site.";

/// The notice on a refused form shown again, its token renewed
const FORM_RENEWED: &str = "The form expired (e.g. open for over an hour, the web UI's \
                            key changed since, with its CSRF secret, or else its admin \
                            password, public host, web UI salt (which setup \
                            rewrites) or CA certificate, or another page signed \
                            in this browser anew, e.g. two tabs opened at once on its \
                            first visit); nothing was changed. It is renewed below, \
                            empty (never what was posted, which another page may have \
                            sent): fill it in again.";

/// The notice for a form whose CSRF token was refused
const FORM_EXPIRED: &str = "The form expired (e.g. open for over an hour, the web UI's \
                            key changed since, with its CSRF secret, or else its admin \
                            password, public host, web UI salt (which setup \
                            rewrites) or CA certificate, or another page signed \
                            in this browser anew, e.g. two tabs opened at once on its \
                            first visit); nothing was changed. Reload the page and \
                            try again.";

/// The sessions page's note when it lists none
const SESSIONS_UNSEEN_LIST: &str = "The web UI runs apart from the VPN server and cannot yet \
                                    see its sessions, so none is listed here. To cut a \
                                    client off, revoke it on the Clients page.";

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
        self.revoked.as_ref().map(|_| {
            Notice::Success(
                "Every certificate issued to that exact name so far is revoked (a name \
                     never issued revokes nothing), and its sessions are disconnected \
                     shortly.",
            )
        })
    }
}

async fn clients_list(
    axum::Extension(session): axum::Extension<csrf::SessionId>,
    axum::extract::Query(query): axum::extract::Query<ClientsQuery>,
) -> Html<String> {
    // Generate CSRF token for forms
    let session_id = session.0.clone();
    let csrf_token = csrf::generate_token(&session_id);

    Html(templates::clients_list(
        &csrf_token,
        query.notice().as_ref(),
    ))
}

async fn new_client_form(
    State(state): State<WebUiState>,
    axum::Extension(session): axum::Extension<csrf::SessionId>,
) -> Html<String> {
    // Generate CSRF token for this session
    let session_id = session.0.clone();
    let csrf_token = csrf::generate_token(&session_id);
    Html(templates::new_client(
        &csrf_token,
        state.config.security.client_cert_lifetime_days,
        None,
        "",
        "",
        0,
    ))
}

#[derive(Deserialize)]
struct CreateClientForm {
    name: String,
    // (optional: none, or none sent, puts no email in the certificate)
    #[serde(default)]
    email: String,
    // (days, 1 to the configured certificate lifetime; none, or empty: that
    // lifetime; taken as text, so one not a number is refused on the form,
    // never by the form's parsing)
    #[serde(default)]
    expires: Option<String>,
    csrf_token: String,
}

/// Whether `email` is an address as a browser's email field takes one
/// (the HTML standard's rule: ASCII, a local part of its allowed
/// characters, and a domain of labels, each 1-63 letters, digits or
/// hyphens, neither starting nor ending with a hyphen), within the mail
/// standards' limits it adds to: at most 64 characters before the @ and
/// 254 in all (the form's field says so, and stops one over 254)
pub(crate) fn valid_email(email: &str) -> bool {
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    // (at most 64 characters before the `@`, 254 in all, as SMTP takes)
    if email.len() > 254 {
        return false;
    }
    let local_ok = (1..=64).contains(&local.len())
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".!#$%&'*+/=?^_`{|}~-".contains(&b));
    let label_ok = |label: &str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    local_ok && domain.split('.').all(label_ok)
}

/// The days a client certificate asked to last `requested` days (none, or
/// empty: `max`) lasts, if a number from 1 to the configured lifetime `max`
fn client_lifetime_days(requested: Option<&str>, max: u32) -> Option<u32> {
    let days = match requested.map(str::trim) {
        None | Some("") => max,
        Some(days) => days.parse().ok()?,
    };
    (1..=max).contains(&days).then_some(days)
}

async fn create_client(
    State(state): State<WebUiState>,
    axum::Extension(session): axum::Extension<csrf::SessionId>,
    Form(form): Form<CreateClientForm>,
) -> Response {
    // (a refused form: again, as filled in, saying why, with a fresh token)
    let session_id = session.0.clone();
    let most_days = state.config.security.client_cert_lifetime_days;
    let refuse = |status: StatusCode, why: &'static str| {
        let csrf_token = csrf::generate_token(&session_id);
        (
            status,
            Html(templates::new_client(
                &csrf_token,
                most_days,
                Some(&templates::Notice::Error(why)),
                &form.name,
                &form.email,
                // (one refused: none chosen, the admin to choose again,
                // never the longest put in its place)
                client_lifetime_days(form.expires.as_deref(), most_days)
                    .unwrap_or(templates::EXPIRY_UNCHOSEN),
            )),
        )
            .into_response()
    };
    // Validate CSRF token (one posted without the session cookie never
    // gets here: see csrf::session_middleware)
    // (renewed empty: what a post with no good token carried, e.g. another
    // same-site page's, is never put one click from being issued)
    if !csrf::validate_token(&session_id, &form.csrf_token) {
        let csrf_token = csrf::generate_token(&session_id);
        return (
            StatusCode::FORBIDDEN,
            Html(templates::new_client(
                &csrf_token,
                most_days,
                Some(&templates::Notice::Error(FORM_RENEWED)),
                "",
                "",
                0,
            )),
        )
            .into_response();
    }

    // The name becomes the certificate's Common Name, which revocation
    // matches exactly: reject a name rather than rewrite it
    let Some(name) = client_name_param(&form.name) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "Invalid client name: 1-64 characters, no surrounding spaces or control characters.",
        );
    };
    // (none: no email in the certificate; one the browser's email field
    // would refuse: refused here too, never issued altered)
    let email = form.email.trim();
    let email = if email.is_empty() {
        None
    } else if valid_email(email) {
        Some(email.to_string())
    } else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "Invalid email address: e.g. alice@example.com, ASCII only, at most 64 characters \
             before the @ and 254 in all.",
        );
    };

    let Some(days) = client_lifetime_days(form.expires.as_deref(), most_days) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "Invalid expiry: choose one the form offers (at most the configured certificate \
             lifetime).",
        );
    };

    // (one form, one certificate: issued once, by its token and what it
    // asks for, and the same result served to that form posted again, e.g.
    // a refreshed result page or a second click, never a second
    // certificate; the same form changed, e.g. back to it and another name
    // given, asks for another, never answered with the first's)
    let key = issue_key(&form.csrf_token, &name, email.as_deref(), days);
    let token_expires = csrf::token_expiry(&form.csrf_token);
    // (an issue that fails: the form again, as filled in, saying why, with
    // a fresh token, as any other refusal, never a bare error page)
    let refill = {
        let (typed_name, typed_email) = (form.name.clone(), form.email.clone());
        move |status: u16, what: &'static str| {
            let what = match status {
                500 => {
                    "Nothing was issued: an internal error occurred (see the server log). \
                        Try again."
                }
                _ => what,
            };
            let csrf_token = csrf::generate_token(&session_id);
            (
                StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Html(templates::new_client(
                    &csrf_token,
                    most_days,
                    Some(&templates::Notice::Error(what)),
                    &typed_name,
                    &typed_email,
                    days,
                )),
            )
                .into_response()
        }
    };
    let work = async move {
        // Load the CA and tls-auth key
        let generator = match load_generator(&state).await {
            Ok(g) => g,
            Err((status, what)) => return Err(refill(status, what)),
        };

        let seen = list_stamp_now(&state.config.revocation_list_path()).await;
        let (user, mail) = (name.clone(), email.clone());
        let generated = match issue("Failed to generate config", move || {
            generator.generate_client_config_lasting(&user, mail.as_deref(), days)
        })
        .await
        {
            Ok(g) => g,
            Err((status, what)) => return Err(refill(status, what)),
        };

        let filename = sanitize_filename_for_download(&generated.filename());
        // (the config and its private key wiped once the page is made, as
        // the page itself is once dropped)
        let mut generated = generated;
        let ovpn_content = zeroize::Zeroizing::new(std::mem::take(&mut generated.ovpn_content));
        let revocation_generation = generated.revocation_generation;
        // (its private key wiped)
        drop(generated);

        // Show download page with auto-download and config preview
        let html = templates::client_download(&name, &filename, &ovpn_content);
        // (what it issued, so an answer from it checks that it is not
        // revoked since)
        Ok((
            Page::html(html),
            Issued {
                name,
                generation: revocation_generation,
                list: state.config.revocation_list_path(),
                seen,
                shared: Default::default(),
            },
        ))
    };
    issue_once(key, work, ISSUE_KEPT, csrf::TOKEN_LIFETIME, token_expires).await
}

/// How long a New Client form's issued result is kept for that form posted
/// again (its page holds the client's private key): then the form is told
/// spent, never issued again, until its token expires
const ISSUE_KEPT: std::time::Duration = std::time::Duration::from_secs(600);

/// The answer to a New Client form that already issued, its page no longer
/// kept (or its client revoked since)
const FORM_SPENT: &str = "This form already issued its client's config, which is no longer \
                          shown (it held the client's private key: kept ten minutes, or \
                          until the client was revoked). Nothing more was issued. To issue \
                          another config, open the form's page again.";

/// The answer to a Quick Generate form posted again once its download is
/// no longer kept
const QUICK_SPENT: &str = "This Quick Generate form already downloaded its client's config, \
                           which is not downloaded again (it held the client's private key: \
                           kept ten minutes). Nothing more was issued. To issue another config \
                           for this client, open the Quick Generate page again; if it was \
                           revoked, the same page issues it again.";

/// What a New Client form's answer issued: its client's name, in its
/// revocation generation, by the list at `list`
#[derive(Clone)]
struct Issued {
    name: String,
    generation: u64,
    list: std::path::PathBuf,
    /// The list as it stood before its issue read it (see [`list_stamp`]):
    /// the same file, unchanged since, cannot have revoked it
    seen: Option<ListStamp>,
    /// What every answer of its issue shares
    shared: std::sync::Arc<IssueShared>,
}

/// What every answer of one issue shares
#[derive(Default)]
struct IssueShared {
    /// Whether an answer has claimed to be its first (see [`FirstClaim`])
    delivered: std::sync::atomic::AtomicBool,
    /// Told when an answer finds its client revoked: its page, holding a
    /// private key no answer will serve, dropped at once
    revoked: tokio::sync::Notify,
    /// When its config was issued: an answer claims to be its first only
    /// within [`FIRST_WINDOW`] of it
    issued_at: std::sync::OnceLock<tokio::time::Instant>,
    /// What its form asked beyond the client, its key leaving it out (Quick
    /// Generate's Mobile optimized box: 1 if ticked)
    variant: std::sync::atomic::AtomicU32,
}

/// How long after an issue an answer may still be its first (see
/// [`FirstClaim`]): e.g. a double click's second request, its first
/// cancelled; never one minutes later, e.g. a refreshed page, which reads
/// the list as any later answer
const FIRST_WINDOW: std::time::Duration = std::time::Duration::from_secs(30);

/// How often a kept page's list is looked at (its stamp, and, changed, the
/// list), so a revoke from elsewhere (e.g. the CLI, another replica) drops
/// the page
const KEPT_CHECK: std::time::Duration = std::time::Duration::from_secs(5);

/// How often a spent Quick Generate issue's list is looked at, for a
/// revoke from elsewhere (one here tells it at once): far less often than
/// a kept page, as it holds no key, and lasts its token's hour
const SPENT_CHECK: std::time::Duration = std::time::Duration::from_secs(60);

/// Returns once `issued`'s client is revoked, by its list as looked at
/// every `every`: read only when changed since it was last read (or its
/// issue read it)
async fn revoked_while_kept(issued: &Issued, every: std::time::Duration) {
    let mut seen = issued.seen.clone();
    let mut read_at: Option<tokio::time::Instant> = None;
    loop {
        tokio::time::sleep(every).await;
        let now = list_stamp_now(&issued.list).await;
        if now.is_some() && now == seen {
            continue;
        }
        // (no stamp to tell a change by, e.g. off Unix, or its directory
        // unreadable: the whole list read at most once a minute, never at
        // every check)
        if now.is_none() && read_at.is_some_and(|at| at.elapsed() < UNSTAMPED_CHECK) {
            continue;
        }
        read_at = Some(tokio::time::Instant::now());
        // (its stamp kept only from a read that said: one that failed is
        // tried again at the next check, never skipped for an unchanged
        // stamp)
        match revoked_since(issued, false).await {
            Some(true) => return,
            Some(false) => seen = now,
            None => {}
        }
    }
}

/// An answer's claim to be its issue's first, the one that may serve its
/// page on a list it cannot read; given up if the answer is dropped
/// before it is made (e.g. a request the browser cancelled, as on a
/// double click), so the next answer may claim it
struct FirstClaim {
    shared: std::sync::Arc<IssueShared>,
    first: bool,
    made: bool,
}

impl FirstClaim {
    fn new(shared: &std::sync::Arc<IssueShared>) -> Self {
        let fresh = shared
            .issued_at
            .get()
            .is_none_or(|at| at.elapsed() < FIRST_WINDOW);
        let first = fresh
            && !shared
                .delivered
                .swap(true, std::sync::atomic::Ordering::SeqCst);
        Self {
            shared: shared.clone(),
            first,
            made: false,
        }
    }
}

impl Drop for FirstClaim {
    fn drop(&mut self) {
        if self.first && !self.made {
            self.shared
                .delivered
                .store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// What tells one revocation list file from another, or from itself
/// changed: its device and inode (a save replaces the file, so a new one),
/// modification time and size; none there, none. Compared only with
/// another this process took of the same path, never with a clock.
#[derive(Clone, PartialEq, Eq, Debug)]
struct ListStamp(Option<(u64, u64, i64, i64, u64)>);

/// The list at `path` as it stands now; none if that cannot be told (e.g.
/// another error reading it, or no inode to compare, as off Unix): the
/// list is then read
fn list_stamp(path: &std::path::Path) -> Option<ListStamp> {
    match std::fs::metadata(path) {
        #[cfg(unix)]
        Ok(meta) => {
            use std::os::unix::fs::MetadataExt;
            Some(ListStamp(Some((
                meta.dev(),
                meta.ino(),
                meta.mtime(),
                meta.mtime_nsec(),
                meta.size(),
            ))))
        }
        #[cfg(not(unix))]
        Ok(_) => None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(ListStamp(None)),
        Err(_) => None,
    }
}

/// [`list_stamp`], off the async runtime (a stat on a slow mount)
async fn list_stamp_now(path: &std::path::Path) -> Option<ListStamp> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || list_stamp(&path))
        .await
        .ok()
        .flatten()
}

/// An answer [`issue_once`] keeps: its body (a page or a download, holding
/// a client's private key, wiped once dropped), its type, and how it
/// downloads
struct Page {
    body: zeroize::Zeroizing<String>,
    content_type: &'static str,
    disposition: Option<String>,
}

impl Page {
    /// An HTML page of `body`
    fn html(body: zeroize::Zeroizing<String>) -> Self {
        Self {
            body,
            content_type: "text/html; charset=utf-8",
            disposition: None,
        }
    }
}

/// A form's issue: running (none yet) or done, its answer and what it
/// issued
type IssueOutcome = Option<(StatusCode, std::sync::Arc<Page>, Option<Issued>)>;

/// Each New Client form's issue in this process, by its token and what it
/// asks for (see [`issue_key`]): each removed by its own task, when it
/// fails or once its token has expired
type Issues = std::collections::HashMap<String, tokio::sync::watch::Receiver<IssueOutcome>>;

/// See [`Issues`]
static ISSUES: std::sync::Mutex<Option<Issues>> = std::sync::Mutex::new(None);

/// How often a kept or spent issue reads its list when the list's stamp
/// cannot be taken (see [`revoked_while_kept`])
const UNSTAMPED_CHECK: std::time::Duration = std::time::Duration::from_secs(60);

/// The reads [`revoked_since`] made of each list (tests count them)
#[cfg(test)]
static LIST_READS: std::sync::Mutex<Option<std::collections::HashMap<std::path::PathBuf, usize>>> =
    std::sync::Mutex::new(None);

/// What a Quick Generate form's issue keys start with
const QUICK_KEY: &str = "quick\0";

/// The key of a New Client form's issue: its token and what it asks for
fn issue_key(token: &str, name: &str, email: Option<&str>, days: u32) -> String {
    format!("{token}\0{name}\0{}\0{days}", email.unwrap_or(""))
}

/// Forgets the issue under `key`, if it is still the one `outcome` is of
/// (never a newer one, the form posted again since)
fn forget_issue(key: &str, outcome: &tokio::sync::watch::Receiver<IssueOutcome>) {
    let mut issues = ISSUES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(issues) = issues.as_mut() {
        if issues
            .get(key)
            .is_some_and(|issue| issue.same_channel(outcome))
        {
            issues.remove(key);
        }
    }
}

/// The answer to a spent form: see [`FORM_SPENT`]
fn spent_outcome(key: &str) -> IssueOutcome {
    spent_outcome_of(key, None)
}

/// [`spent_outcome`], still saying what it issued (`issued`: its client,
/// never its key), so a revoke finds it (see [`drop_revoked_issues`]); as
/// a Quick Generate form's, by its `key`, its own words
fn spent_outcome_of(key: &str, issued: Option<Issued>) -> IssueOutcome {
    let why = if key.starts_with(QUICK_KEY) {
        QUICK_SPENT
    } else {
        FORM_SPENT
    };
    Some((
        StatusCode::CONFLICT,
        std::sync::Arc::new(Page::html(zeroize::Zeroizing::new(
            templates::error_page_to(409, why, form_of(key)),
        ))),
        issued,
    ))
}

/// The form an issue under `key` came from (its page, and a link's label
/// for it): its answers' links lead back to it, as their words say
fn form_of(key: &str) -> (&'static str, &'static str) {
    if key.starts_with(QUICK_KEY) {
        ("/admin/clients/quick-generate", "Back to Quick Generate")
    } else {
        ("/admin/clients/new", "Back to New Client")
    }
}

/// Bytes that wipe themselves once the HTTP stack drops them
struct Wiped(zeroize::Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for Wiped {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// A body of `bytes`, e.g. a page holding a client's private key, copied
/// once, at its final size, and wiped once sent
fn wiped_body(bytes: &[u8]) -> axum::body::Body {
    axum::body::Body::from(wiped_bytes(bytes))
}

/// `bytes`, copied into a buffer wiped once dropped
fn wiped_bytes(bytes: &[u8]) -> axum::body::Bytes {
    axum::body::Bytes::from_owner(Wiped(zeroize::Zeroizing::new(bytes.to_vec())))
}

/// A first answer's body: its claim (see [`FirstClaim`]) made only once
/// its bytes are handed to the connection; dropped before, e.g. a request
/// cancelled as its answer was made, the claim given up
struct ClaimedBody {
    bytes: Option<axum::body::Bytes>,
    claim: Option<FirstClaim>,
}

impl axum::body::HttpBody for ClaimedBody {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let bytes = self.bytes.take();
        if let Some(mut claim) = self.claim.take() {
            claim.made = bytes.is_some();
        }
        std::task::Poll::Ready(bytes.map(|bytes| Ok(hyper::body::Frame::data(bytes))))
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(self.bytes.as_ref().map_or(0, |b| b.len() as u64))
    }
}

/// Whether `issued` is revoked now, by its list as read now (by any
/// process: e.g. the CLI or another replica); none if the list cannot be
/// read, once more after a moment
/// (`first`: the answer right after the issue, which alone may skip
/// reading a list unchanged since: a later one, as minutes may have passed,
/// e.g. for an inode reused within a coarse file clock's tick, always reads)
async fn revoked_since(issued: &Issued, first: bool) -> Option<bool> {
    // (the same file as before its issue read it, unchanged: not read
    // again, nothing revoked since)
    if first && issued.seen.is_some() && list_stamp_now(&issued.list).await == issued.seen {
        return Some(false);
    }
    for attempt in 0..2 {
        if attempt > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let issued = issued.clone();
        let read = tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            {
                *LIST_READS
                    .lock()
                    .unwrap()
                    .get_or_insert_with(Default::default)
                    .entry(issued.list.clone())
                    .or_default() += 1;
            }
            corevpn_config::RevocationList::load(&issued.list)
                .map(|list| list.is_revoked(&issued.name, issued.generation))
                .map_err(|e| e.to_string())
        })
        .await;
        match read {
            Ok(Ok(revoked)) => {
                return Some(revoked);
            }
            Ok(Err(e)) => {
                tracing::warn!("Reading the revocation list before serving a kept config: {e}");
            }
            Err(e) => {
                tracing::warn!("Reading the revocation list before serving a kept config: {e}");
            }
        }
    }
    None
}

/// The heading of [`REVOKED_WHILE_ISSUED`]'s page: nothing was issued,
/// never "not issued again"
const REVOKED_TITLE: &str = "Revoked While Issued";

/// The answer to a form whose client was revoked while its config was
/// being issued
const REVOKED_WHILE_ISSUED: &str = "This client was revoked while its config was being issued, so \
                                    the config is not shown: it would not connect. To issue \
                                    the client again, open the form's page again.";

/// The answer to a form posted again whose kept config cannot be served
/// now: the revocation list, which says whether its client stands, could
/// not be read
const LIST_UNCHECKED: &str = "This form already issued its client's config, but the revocation \
                              list could not be read to check that the client still stands, \
                              so it is not shown again now. Nothing more was issued. Try \
                              again shortly.";

/// Answers the form under `key` (see [`issue_key`]) with `work`'s answer,
/// issuing once: `work` runs as its own task, so a request dropped
/// meanwhile (e.g. a second click) never cancels it, and the same form
/// posted again while it runs, or within `kept` of its success, is given
/// the same answer; after, until `spent_for` from its success (its token's
/// lifetime; none if no longer than `kept`), and while the wall clock is
/// not past `expires` (its token's own expiry), it is told spent
/// ([`FORM_SPENT`]), never issued again (this process run only: kept in
/// memory, so after a restart, or on another replica, the same form issues
/// again). One
/// that failed is forgotten at once, so the form may be posted again. An
/// answer that issued a client revoked since, by anyone, is told spent too,
/// never shown its revoked certificate as issued.
async fn issue_once(
    key: String,
    work: impl std::future::Future<Output = Result<(Page, Issued), Response>> + Send + 'static,
    kept: std::time::Duration,
    spent_for: std::time::Duration,
    expires: u64,
) -> Response {
    issue_once_as(key, 0, work, kept, spent_for, expires).await
}

/// [`issue_once`], for a form that asked for `variant` beyond what its key
/// holds (see [`IssueShared::variant`]): an answer from an issue of
/// another variant, e.g. one still running when this request came, is
/// told so (409), never served as if asked for
async fn issue_once_as(
    key: String,
    variant: u32,
    work: impl std::future::Future<Output = Result<(Page, Issued), Response>> + Send + 'static,
    kept: std::time::Duration,
    spent_for: std::time::Duration,
    expires: u64,
) -> Response {
    // (taken by the issue it starts, if it starts one; else kept, so a
    // Quick Generate form whose client was revoked since issues it again)
    let mut work = Some(work);
    let mut outcome = {
        let mut issues = ISSUES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let issues = issues.get_or_insert_with(Default::default);
        match issues.get(&key) {
            Some(issue) => issue.clone(),
            None => {
                let (sender, outcome) = tokio::sync::watch::channel(None);
                issues.insert(key.clone(), outcome.clone());
                let (key, mine) = (key.clone(), outcome.clone());
                let work = work.take().expect("an issue's work, taken once");
                tokio::spawn(async move {
                    // (its own task: one that panics is a failure, forgotten
                    // as any other, even with no request waiting)
                    let done = match tokio::spawn(work).await {
                        Ok(done) => done,
                        Err(e) => {
                            tracing::error!("Issuing a New Client form's config: task failed: {e}");
                            Err(error_response(500, "Failed to generate configuration"))
                        }
                    };
                    let (page, issued) = match done {
                        Ok(issued) => issued,
                        Err(response) => {
                            let status = response.status();
                            let body = axum::body::to_bytes(response.into_body(), 16 << 20)
                                .await
                                .map(|b| String::from_utf8_lossy(&b).into_owned())
                                .unwrap_or_default();
                            forget_issue(&key, &mine);
                            let _ = sender.send(Some((
                                status,
                                std::sync::Arc::new(Page::html(zeroize::Zeroizing::new(body))),
                                None,
                            )));
                            return;
                        }
                    };
                    let shared = issued.shared.clone();
                    let watched = issued.clone();
                    let _ = shared.issued_at.set(tokio::time::Instant::now());
                    sender.send_replace(Some((
                        StatusCode::OK,
                        std::sync::Arc::new(page),
                        Some(issued),
                    )));
                    // (kept, unless its client is revoked: found by an
                    // answer, a revoke here, or its list looked at)
                    let begun = tokio::time::Instant::now();
                    let revoked = tokio::select! {
                        () = tokio::time::sleep(kept) => false,
                        () = shared.revoked.notified() => true,
                        () = revoked_while_kept(&watched, KEPT_CHECK) => true,
                    };
                    let waited = begun.elapsed();
                    // (its page, holding a private key, dropped)
                    sender.send_replace(spent_outcome_of(&key, Some(watched.clone())));
                    // (a Quick Generate one, its client revoked, by now or
                    // later, forgotten: its page, left open as its config
                    // downloads, may issue its client again, in the new
                    // generation)
                    let quick = key.starts_with(QUICK_KEY);
                    if quick && revoked {
                        forget_issue(&key, &mine);
                        return;
                    }
                    let spent = async {
                        if spent_for > waited {
                            tokio::time::sleep(spent_for - waited).await;
                        }
                        // (and while its token is good by the wall clock,
                        // which its check reads: one stepped back, e.g. by
                        // NTP, never lets the form issue again)
                        loop {
                            let now = csrf::unix_now();
                            if now > expires {
                                break;
                            }
                            tokio::time::sleep(std::time::Duration::from_secs(
                                (expires - now + 1).min(60),
                            ))
                            .await;
                        }
                    };
                    if quick {
                        tokio::select! {
                            () = spent => {}
                            () = shared.revoked.notified() => {}
                            () = revoked_while_kept(&watched, SPENT_CHECK) => {}
                        }
                    } else {
                        spent.await;
                    }
                    forget_issue(&key, &mine);
                });
                outcome
            }
        }
    };
    let answer = outcome
        .wait_for(Option::is_some)
        .await
        .ok()
        .and_then(|done| done.clone());
    // (its client revoked since: never told to use that config; the
    // checks below say so, or issue it again)
    if let Some((StatusCode::OK, _, Some(issued))) = &answer {
        if issued
            .shared
            .variant
            .load(std::sync::atomic::Ordering::SeqCst)
            != variant
            && revoked_since(issued, false).await != Some(true)
        {
            return (
                StatusCode::CONFLICT,
                Html(templates::error_page_to(
                    409,
                    QUICK_OTHER_VARIANT,
                    form_of(&key),
                )),
            )
                .into_response();
        }
    }
    // (its client revoked since, e.g. while it issued, or from the CLI:
    // told spent. The list unreadable: the first answer served, as issued
    // just now; a later one, holding the same key, not shown again until
    // the list says its client stands, the form left as it was)
    let quick = key.starts_with(QUICK_KEY);
    // (a Quick Generate form spent, its client revoked since, e.g. from the
    // CLI, before the issue's own look at the list: issued again now, as
    // its page says, never told spent)
    let mut again = match &answer {
        Some((StatusCode::CONFLICT, _, Some(issued))) if quick => {
            revoked_since(issued, false).await == Some(true)
        }
        _ => false,
    };
    let mut served = None;
    let answer = match answer {
        Some((StatusCode::OK, page, Some(issued))) => {
            // (the first answer made: the one that started the issue, or,
            // that one dropped, e.g. cancelled by a double click, the next)
            let mut claim = FirstClaim::new(&issued.shared);
            let first = claim.first;
            let revoked = revoked_since(&issued, first).await;
            if revoked == Some(true) {
                issued.shared.revoked.notify_one();
            }
            match revoked {
                // (revoked while it issued: this request never saw its
                // config; the claim made, so a later answer is told spent)
                Some(true) if first => {
                    claim.made = true;
                    Some((
                        StatusCode::CONFLICT,
                        std::sync::Arc::new(Page::html(zeroize::Zeroizing::new(
                            templates::error_page_titled(
                                409,
                                Some(REVOKED_TITLE),
                                REVOKED_WHILE_ISSUED,
                                form_of(&key),
                            ),
                        ))),
                        None,
                    ))
                }
                // (this request started the issue, another answer the first:
                // it never downloaded anything, so told revoked, never spent)
                Some(true) if work.is_none() => Some((
                    StatusCode::CONFLICT,
                    std::sync::Arc::new(Page::html(zeroize::Zeroizing::new(
                        templates::error_page_titled(
                            409,
                            Some(REVOKED_TITLE),
                            REVOKED_WHILE_ISSUED,
                            form_of(&key),
                        ),
                    ))),
                    None,
                )),
                Some(true) => {
                    // (a Quick Generate one: issued again, as above)
                    again = quick;
                    spent_outcome(&key)
                }
                None if !first => Some((
                    StatusCode::SERVICE_UNAVAILABLE,
                    std::sync::Arc::new(Page::html(zeroize::Zeroizing::new(
                        templates::error_page_to(503, LIST_UNCHECKED, form_of(&key)),
                    ))),
                    None,
                )),
                _ => {
                    // (made once its body is handed to the connection, never
                    // before: one cancelled sooner leaves the next first)
                    served = Some(claim);
                    Some((StatusCode::OK, page, Some(issued)))
                }
            }
        }
        answer => answer,
    };
    if again {
        if let Some(work) = work.take() {
            forget_issue(&key, &outcome);
            return Box::pin(issue_once_as(key, variant, work, kept, spent_for, expires)).await;
        }
    }
    match answer {
        Some((status, page, _)) => {
            let body = match served {
                Some(claim) => axum::body::Body::new(ClaimedBody {
                    bytes: Some(wiped_bytes(page.body.as_bytes())),
                    claim: Some(claim),
                }),
                None => wiped_body(page.body.as_bytes()),
            };
            let mut response =
                (status, [(header::CONTENT_TYPE, page.content_type)], body).into_response();
            if let Some(disposition) = page
                .disposition
                .as_deref()
                .and_then(|d| header::HeaderValue::from_str(d).ok())
            {
                response
                    .headers_mut()
                    .insert(header::CONTENT_DISPOSITION, disposition);
            }
            response
        }
        // (its task ended with no answer, e.g. a panic: forgotten, so the
        // form may be posted again)
        None => {
            forget_issue(&key, &outcome);
            error_response(500, "Failed to generate configuration")
        }
    }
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
    let revoked_on = path.clone();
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
        Ok(Ok(list)) => {
            drop_revoked_issues(&list, &revoked_on);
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

/// Every kept New Client page issued against the list at `path` whose
/// client `list` (that list, as written) revokes, holding a
/// private key no answer will serve, dropped at once (see
/// [`IssueShared::revoked`]); one issued since, in the new generation, kept
fn drop_revoked_issues(list: &corevpn_config::RevocationList, path: &std::path::Path) {
    let mut issues = ISSUES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(issues) = issues.as_mut() {
        issues.retain(|key, issue| {
            let revoked = match issue.borrow().as_ref() {
                Some((_, _, Some(issued)))
                    if issued.list == path && list.is_revoked(&issued.name, issued.generation) =>
                {
                    issued.shared.revoked.notify_one();
                    true
                }
                _ => false,
            };
            // (a Quick Generate one also forgotten: its page, left open as
            // its config downloads, may issue its client again, in the new
            // generation, never told spent)
            !(revoked && key.starts_with(QUICK_KEY))
        });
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

/// Quick generate form - simple one-field form for fast config generation
async fn quick_generate_form(
    axum::Extension(session): axum::Extension<csrf::SessionId>,
) -> Html<String> {
    let session_id = session.0.clone();
    let csrf_token = csrf::generate_token(&session_id);
    Html(templates::quick_generate(&csrf_token, None, "", false))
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
    // (a refused form: again, as filled in, saying why, with a fresh token)
    let session_id = session.0.clone();
    let refuse = |status: StatusCode, why: &'static str| {
        let csrf_token = csrf::generate_token(&session_id);
        (
            status,
            Html(templates::quick_generate(
                &csrf_token,
                Some(&templates::Notice::Error(why)),
                &form.name,
                form.mobile,
            )),
        )
            .into_response()
    };
    // Validate CSRF token
    if !csrf::validate_token(&session_id, &form.csrf_token) {
        // (renewed empty, as New Client's)
        let csrf_token = csrf::generate_token(&session_id);
        return (
            StatusCode::FORBIDDEN,
            Html(templates::quick_generate(
                &csrf_token,
                Some(&templates::Notice::Error(FORM_RENEWED)),
                "",
                false,
            )),
        )
            .into_response();
    }

    // Validate the name (used exactly as the certificate's Common Name)
    let Some(name) = client_name_param(&form.name) else {
        return refuse(
            StatusCode::BAD_REQUEST,
            "Invalid client name: 1-64 characters, no surrounding spaces or control characters.",
        );
    };

    // (one click, one certificate: the same form posted again for the
    // same client, e.g. a second click, gets the same download for ten
    // minutes, then is told spent while its token is good, never issued a
    // second certificate, whatever its Mobile optimized box says; its page
    // stays, its form issuing the next client)
    let key = format!("{QUICK_KEY}{}", issue_key(&form.csrf_token, &name, None, 0));
    // (its config issued with the box the other way, kept or still being
    // made: said so, never the other variant served as if asked for)
    let variant = u32::from(form.mobile);
    let token_expires = csrf::token_expiry(&form.csrf_token);
    // (an issue that fails: the form again, as filled in, saying why, as
    // New Client's, never a bare error page)
    let failed = {
        let (session_id, typed_name, mobile) = (session_id.clone(), form.name.clone(), form.mobile);
        move |status: u16, what: &'static str| {
            let what = match status {
                500 => {
                    "Nothing was issued: an internal error occurred (see the server log). \
                     Try again."
                }
                _ => what,
            };
            let csrf_token = csrf::generate_token(&session_id);
            (
                StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                Html(templates::quick_generate(
                    &csrf_token,
                    Some(&templates::Notice::Error(what)),
                    &typed_name,
                    mobile,
                )),
            )
                .into_response()
        }
    };
    let mobile = form.mobile;
    let work = async move {
        // Load the CA and tls-auth key
        let generator = match load_generator(&state).await {
            Ok(g) => g,
            Err((status, what)) => return Err(failed(status, what)),
        };

        // Generate config (mobile or standard)
        let seen = list_stamp_now(&state.config.revocation_list_path()).await;
        let user = name.clone();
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
            Err((status, what)) => return Err(failed(status, what)),
        };

        let filename = if mobile {
            let safe_name = name.replace(['@', '.', ' '], "_");
            sanitize_filename_for_download(&format!("{}-mobile.ovpn", safe_name))
        } else {
            sanitize_filename_for_download(&generated.filename())
        };
        // (the config, holding the private key, wiped once sent; the key
        // itself as `generated` drops)
        let mut generated = generated;
        let content = zeroize::Zeroizing::new(std::mem::take(&mut generated.ovpn_content));
        let generation = generated.revocation_generation;
        drop(generated);

        Ok((
            Page {
                body: content,
                content_type: "application/x-openvpn-profile",
                disposition: Some(content_disposition(&filename)),
            },
            Issued {
                name,
                generation,
                list: state.config.revocation_list_path(),
                seen,
                shared: std::sync::Arc::new(IssueShared {
                    variant: std::sync::atomic::AtomicU32::new(variant),
                    ..Default::default()
                }),
            },
        ))
    };
    // (kept ten minutes, then, while its token is good, the same form for
    // the same client told spent: never a second certificate from it)
    issue_once_as(
        key,
        variant,
        work,
        ISSUE_KEPT,
        csrf::TOKEN_LIFETIME,
        token_expires,
    )
    .await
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

    // (none it can see: say why, the list being this process's alone)
    let notice = session_infos
        .is_empty()
        .then_some(templates::Notice::Info(SESSIONS_UNSEEN_LIST));
    Html(templates::sessions_list(&session_infos, notice.as_ref()))
}

async fn settings_page(State(state): State<WebUiState>) -> Html<String> {
    let config = &state.config;

    let (oauth_enabled, oauth_provider) = config
        .oauth
        .as_ref()
        .map(|o| (o.enabled, Some(o.provider.as_str())))
        .unwrap_or((false, None));

    let html = templates::settings(
        &config.server.public_host,
        config.server.listen_addr.port(),
        &config.server.protocol,
        &config.network.subnet,
        config.server.max_clients,
        oauth_enabled,
        oauth_provider,
        config.security.tls_auth,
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

/// Issues a client config with `f`, off the async runtime; a failure
/// logged as `what`, and given as its status and what to say (see
/// [`generation_failure`])
async fn issue(
    what: &'static str,
    f: impl FnOnce() -> corevpn_config::Result<corevpn_config::generator::GeneratedConfig>
    + Send
    + 'static,
) -> Result<corevpn_config::generator::GeneratedConfig, (u16, &'static str)> {
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(generated)) => Ok(generated),
        Ok(Err(e)) => {
            tracing::error!("{what}: {e}");
            Err(generation_failure(&e))
        }
        Err(e) => {
            tracing::error!("{what}: task failed: {e}");
            Err((500, "Failed to generate configuration"))
        }
    }
}

/// What the admin is told of `e`, a client config not issued: the
/// revocation list's lock another process holds (a revocation in progress,
/// or a stuck holder of its `.lock` file) says so, to retry (a 500's
/// message is never shown)
/// (its kinds told in [`revoke_failure`]'s order, so one error is never
/// named two ways)
fn generation_failure(e: &corevpn_config::ConfigError) -> (u16, &'static str) {
    // (a lock file this user cannot open never gets here: issuing, which
    // only reads the list, reads past it, warned of in the log)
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
    } else if corevpn_config::RevocationList::kept_changing(e) {
        (
            503,
            "The revocation list's lock file kept being replaced (e.g. a stale lock \
             cleared during an upgrade): try again shortly",
        )
    } else if corevpn_config::RevocationList::queued_here(e) {
        (
            503,
            "The web UI was busy with its other uses of the revocation list throughout \
             (e.g. many issues at once, or a read slow on its mount), so nothing is \
             issued: try again shortly, and see the server log if it persists",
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
) -> Result<corevpn_config::generator::ConfigGenerator, (u16, &'static str)> {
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
            Err((status, what))
        }
        Err(e) => {
            tracing::error!("Failed to load CA: task failed: {e}");
            Err((500, "Failed to load CA"))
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

async fn app_css() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        templates::APP_CSS,
    )
        .into_response()
}

async fn app_js() -> Response {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        templates::APP_JS,
    )
        .into_response()
}

/// CSP middleware - add Content-Security-Policy headers
async fn csp_middleware(request: Request, next: Next) -> Response {
    // (the stylesheet or script asked for at this build's version, as the
    // pages link them: the same bytes for good, so kept by the browser)
    let this_asset = request.uri().path().starts_with("/static/")
        && request.uri().query() == Some(&format!("v={}", templates::asset_version()));
    let mut response = next.run(request).await;

    // Add strict CSP header
    // (nothing but the web UI's own: no script inline or from a CDN, nor
    // a font or stylesheet from elsewhere, which would learn each admin's
    // address; its pages hold client keys and form tokens)
    let csp = "default-src 'self'; \
               script-src 'self'; \
               style-src 'self'; \
               font-src 'self'; \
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

    // (the legacy XSS auditor off: where a browser still has it, its
    // blocking can be made to leak what a page holds; the CSP does its work)
    response.headers_mut().insert(
        header::X_XSS_PROTECTION,
        header::HeaderValue::from_static("0"),
    );

    response.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("strict-origin-when-cross-origin"),
    );

    // (never kept by a browser's cache or a proxy: pages hold forms' CSRF
    // tokens, and issued configs a client's private key; the stylesheet and
    // script at their version alone are, holding neither)
    if this_asset && response.status() == StatusCode::OK {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("public, max-age=31536000, immutable"),
        );
    } else {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("no-store"),
        );
        response
            .headers_mut()
            .insert(header::PRAGMA, header::HeaderValue::from_static("no-cache"));
    }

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

    #[test]
    fn an_email_is_taken_as_a_browser_takes_it() {
        assert!(valid_email("alice@example.com"));
        assert!(valid_email(&format!("{}@example.com", "a".repeat(64))));
        assert!(!valid_email(&format!("{}@example.com", "a".repeat(65))));
        assert!(!valid_email(&format!("a@{}.com", "b.".repeat(130))));
        assert!(valid_email("ops@intranet"));
        assert!(valid_email("a.b+c@x-y.example"));
        assert!(!valid_email("alice"));
        assert!(!valid_email("@example.com"));
        assert!(!valid_email("a@b@example.com"));
        assert!(!valid_email("a@b..c"));
        assert!(!valid_email("a@-x.com"));
        assert!(!valid_email("a@x.c-"));
        assert!(!valid_email("josé@example.com"));
        assert!(!valid_email("alice@exämple.com"));
    }

    #[tokio::test]
    async fn an_expired_form_comes_back_renewed_and_empty() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path());
        let session = csrf::SessionId("test-session".into());
        let body = |response: Response| async move {
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            String::from_utf8_lossy(&bytes).to_string()
        };
        let created = create_client(
            State(state.clone()),
            axum::Extension(session.clone()),
            Form(CreateClientForm {
                name: "alice".into(),
                email: "alice@example.com".into(),
                expires: Some("7".into()),
                csrf_token: "stale".into(),
            }),
        )
        .await;
        assert_eq!(created.status(), 403);
        let page = body(created).await;
        assert!(page.contains("The form expired"), "{page}");
        // (never what was posted: another page's values one click from issue)
        assert!(!page.contains(r#"value="alice@example.com""#));
        assert!(!page.contains(r#"value="alice""#));
        assert!(!page.contains(r#"<option value="7" selected>"#));
        let quick = quick_generate_download(
            State(state),
            axum::Extension(session),
            Form(QuickGenerateForm {
                name: "alice".into(),
                mobile: true,
                csrf_token: "stale".into(),
            }),
        )
        .await;
        assert_eq!(quick.status(), 403);
        let page = body(quick).await;
        assert!(page.contains("The form expired") && !page.contains(r#"value="alice""#));
        assert!(page.contains("fill it in again"));
    }

    #[tokio::test]
    async fn a_form_issues_once() {
        let dir = tempfile::tempdir().unwrap();
        let session = csrf::SessionId("issues-once".into());
        let post = |token: String| {
            create_client(
                State(test_state(dir.path())),
                axum::Extension(session.clone()),
                Form(CreateClientForm {
                    name: "alice-once".into(),
                    email: String::new(),
                    expires: None,
                    csrf_token: token,
                }),
            )
        };
        let body = |response: Response| async move {
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            String::from_utf8_lossy(&bytes).into_owned()
        };
        // (an issue that fails, as here with no CA yet, is forgotten: the
        // same form posts again and is tried again)
        let token = csrf::generate_token(&session.0);
        // (told on the form, as filled in, never a bare error page)
        let failed = post(token.clone()).await;
        assert_eq!(failed.status(), 500);
        let failed = body(failed).await;
        assert!(failed.contains("Nothing was issued"), "{failed}");
        assert!(failed.contains(r#"value="alice-once""#), "{failed}");
        let ca = corevpn_crypto::CertificateAuthority::new("Test CA", "test", 30).unwrap();
        let config = test_state(dir.path()).config;
        std::fs::write(config.ca_cert_path(), ca.certificate_pem()).unwrap();
        std::fs::write(config.ca_key_path(), ca.private_key_pem()).unwrap();
        let first = post(token.clone()).await;
        assert_eq!(first.status(), 200);
        let first = body(first).await;
        assert!(first.contains("BEGIN"), "{first}");
        // (posted again, e.g. a refreshed result page or a second click:
        // the same config, never a second certificate)
        let again = post(token.clone()).await;
        assert_eq!(again.status(), 200);
        assert_eq!(body(again).await, first);
        // (both at once: one issue, one answer)
        let (a, b) = tokio::join!(post(token.clone()), post(token.clone()));
        assert_eq!(body(a).await, first);
        assert_eq!(body(b).await, first);
        // (another form: another certificate)
        let other = body(post(csrf::generate_token(&session.0)).await).await;
        assert_ne!(other, first);
        // (the same form changed, e.g. back to it and another name given:
        // the client it asks for, never the first's config)
        let bob = create_client(
            State(test_state(dir.path())),
            axum::Extension(session.clone()),
            Form(CreateClientForm {
                name: "bob-once".into(),
                email: String::new(),
                expires: None,
                csrf_token: token.clone(),
            }),
        )
        .await;
        assert_eq!(bob.status(), 200);
        let bob = body(bob).await;
        assert_ne!(bob, first);
        assert!(bob.contains("bob-once"), "{bob}");
        // (alice revoked: her form, refreshed, is told spent, never shown
        // her revoked certificate as issued)
        assert!(
            ISSUES
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|issues| issues.values().any(|issue| issue
                    .borrow()
                    .as_ref()
                    .is_some_and(|o| o.0 == StatusCode::OK
                        && o.2.as_ref().is_some_and(|i| i.name == "alice-once"))))
        );
        let revoked = revoke_client_by_name(
            State(test_state(dir.path())),
            axum::Extension(session.clone()),
            Form(RevokeByNameForm {
                name: "alice-once".into(),
                csrf_token: csrf::generate_token(&session.0),
            }),
        )
        .await
        .into_response();
        // (its kept page, holding a private key, dropped once the client
        // is revoked here, the form never posted again)
        let kept_for = |name: &str| {
            ISSUES.lock().unwrap().as_ref().is_some_and(|issues| {
                issues.values().any(|issue| {
                    issue.borrow().as_ref().is_some_and(|o| {
                        o.0 == StatusCode::OK && o.2.as_ref().is_some_and(|i| i.name == name)
                    })
                })
            })
        };
        assert_eq!(
            revoked.headers()[axum::http::header::LOCATION],
            "/admin/clients?revoked=1"
        );
        for _ in 0..1000 {
            if !kept_for("alice-once") {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(!kept_for("alice-once"));
        let refreshed = post(token.clone()).await;
        assert_eq!(refreshed.status(), 409);
        assert!(body(refreshed).await.contains("already issued"));
    }

    /// A page issued for `name`, by a list never written (none revoked)
    fn issued_as(name: &str) -> (Page, Issued) {
        (
            Page::html(zeroize::Zeroizing::new("issued".to_string())),
            Issued {
                name: name.into(),
                generation: 0,
                list: std::path::PathBuf::from("/nonexistent/corevpn-test/revoked.json"),
                seen: None,
                shared: Default::default(),
            },
        )
    }

    // (on a paused clock, which moves on only when every task waits: no
    // window a loaded machine could miss)
    #[tokio::test(start_paused = true)]
    async fn an_issued_result_is_dropped_once_kept_and_never_issued_again() {
        let runs = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let post = |key: &'static str, runs: std::sync::Arc<std::sync::atomic::AtomicUsize>| {
            issue_once(
                key.into(),
                async move {
                    runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(issued_as("t"))
                },
                std::time::Duration::from_secs(600),
                std::time::Duration::from_secs(3600),
                0,
            )
        };
        let held = |key: &str| {
            ISSUES
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|issues| issues.contains_key(key))
        };
        assert_eq!(post("kept-test", runs.clone()).await.status(), 200);
        assert_eq!(post("kept-test", runs.clone()).await.status(), 200);
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 1);
        // (its page, holding a private key, dropped once kept: the form
        // told spent, never issued again, while its token is good)
        tokio::time::sleep(std::time::Duration::from_secs(601)).await;
        let spent = post("kept-test", runs.clone()).await;
        assert_eq!(spent.status(), 409);
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 1);
        // (and forgotten once its token has expired)
        tokio::time::sleep(std::time::Duration::from_secs(3001)).await;
        assert!(!held("kept-test"));
        // (its client revoked since, by anyone: told spent; one issued
        // after the revoke, in the new generation, never)
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("revoked.json");
        let issuing = |key: &str,
                       generation: u64,
                       hold: Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>| {
            let list = list.clone();
            issue_once(
                key.into(),
                async move {
                    let seen = list_stamp_now(&list).await;
                    // (the list's stamp taken: told so, then held)
                    if let Some((stamped, hold)) = hold {
                        let _ = stamped.send(());
                        let _ = hold.await;
                    }
                    Ok((
                        Page::html(zeroize::Zeroizing::new("issued".to_string())),
                        Issued {
                            name: "carol".into(),
                            generation,
                            list,
                            seen,
                            shared: Default::default(),
                        },
                    ))
                },
                std::time::Duration::from_secs(60),
                std::time::Duration::from_secs(60),
                0,
            )
        };
        assert_eq!(issuing("carol-0", 0, None).await.status(), 200);
        corevpn_config::RevocationList::update(&list, |l| l.revoke("carolyn")).unwrap();
        assert_eq!(issuing("carol-0", 0, None).await.status(), 200);
        corevpn_config::RevocationList::update(&list, |l| l.revoke("carol")).unwrap();
        assert_eq!(issuing("carol-0", 0, None).await.status(), 409);
        let generation = corevpn_config::RevocationList::load(&list)
            .unwrap()
            .current_generation("carol");
        assert_eq!(issuing("carol-1", generation, None).await.status(), 200);
        // (a revoke while its issue still runs: told spent as it ends)
        let (release, hold) = tokio::sync::oneshot::channel::<()>();
        let (stamped, was_stamped) = tokio::sync::oneshot::channel::<()>();
        let running = tokio::spawn(issuing("carol-2", generation, Some((stamped, hold))));
        // (revoked once the issue has read the list, as one revoked before
        // would issue in the new generation)
        was_stamped.await.unwrap();
        corevpn_config::RevocationList::update(&list, |l| l.revoke("carol")).unwrap();
        release.send(()).unwrap();
        // (told so, never that a config it never saw was shown before)
        let running = running.await.unwrap();
        assert_eq!(running.status(), 409);
        let bytes = axum::body::to_bytes(running.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(
            String::from_utf8_lossy(&bytes).contains("revoked while its config was being issued")
        );
        // (posted again at once, before its page is dropped, e.g. a double
        // click: told spent, never again that it was revoked as it issued)
        let generation = corevpn_config::RevocationList::load(&list)
            .unwrap()
            .current_generation("carol");
        let (release, hold) = tokio::sync::oneshot::channel::<()>();
        let (stamped, was_stamped) = tokio::sync::oneshot::channel::<()>();
        let (first, ()) = tokio::join!(
            issuing("carol-3", generation, Some((stamped, hold))),
            async {
                was_stamped.await.unwrap();
                corevpn_config::RevocationList::update(&list, |l| l.revoke("carol")).unwrap();
                release.send(()).unwrap();
            }
        );
        assert_eq!(first.status(), 409);
        // (this task not yet given way: the issue's own task, told of the
        // revoke, has not dropped its page)
        let again = issuing("carol-3", generation, None).await;
        assert_eq!(again.status(), 409);
        let bytes = axum::body::to_bytes(again.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&bytes).contains("already issued"));
        // (its page, holding a key no answer serves, dropped at once, never
        // kept for its minute)
        let kept_page = || {
            ISSUES
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|issues| issues.get("carol-2").cloned())
                .is_some_and(|issue| {
                    issue
                        .borrow()
                        .as_ref()
                        .is_some_and(|o| o.0 == StatusCode::OK)
                })
        };
        for _ in 0..100 {
            if !kept_page() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(!kept_page());
    }

    #[tokio::test]
    async fn a_revoke_drops_only_its_clients_kept_pages() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked.json");
        let issue = |key: &'static str, name: &'static str, generation: u64, here: bool| {
            let path = path.clone();
            issue_once(
                key.into(),
                async move {
                    let (page, mut issued) = issued_as(name);
                    issued.generation = generation;
                    if here {
                        issued.list = path;
                    }
                    Ok((page, issued))
                },
                std::time::Duration::from_secs(600),
                std::time::Duration::from_secs(3600),
                0,
            )
        };
        assert_eq!(issue("drop-victim", "victim", 0, true).await.status(), 200);
        assert_eq!(
            issue("drop-reissued", "victim", 1, true).await.status(),
            200
        );
        assert_eq!(
            issue("drop-bystander", "bystander", 0, true).await.status(),
            200
        );
        assert_eq!(
            issue("drop-elsewhere", "victim", 0, false).await.status(),
            200
        );
        let kept = |key: &str| {
            ISSUES
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|issues| issues.get(key).cloned())
                .is_some_and(|issue| {
                    issue
                        .borrow()
                        .as_ref()
                        .is_some_and(|o| o.0 == StatusCode::OK)
                })
        };
        let list = corevpn_config::RevocationList::update(&path, |l| l.revoke("victim")).unwrap();
        drop_revoked_issues(&list, &path);
        for _ in 0..1000 {
            if !kept("drop-victim") {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(!kept("drop-victim"));
        // (another client's, and one issued since, in the new generation)
        assert!(kept("drop-bystander"));
        assert!(kept("drop-reissued"));
        // (one issued against another list, which never revoked it)
        assert!(kept("drop-elsewhere"));
    }

    // (on a paused clock: its checks every few seconds, never a real wait)
    #[tokio::test(start_paused = true)]
    async fn a_revoke_from_elsewhere_drops_a_kept_page() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked.json");
        let kept = |key: &str| {
            ISSUES
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|issues| issues.get(key).cloned())
                .is_some_and(|issue| {
                    issue
                        .borrow()
                        .as_ref()
                        .is_some_and(|o| o.0 == StatusCode::OK)
                })
        };
        let issue = |key: &'static str| {
            let path = path.clone();
            issue_once(
                key.into(),
                async move {
                    let seen = list_stamp_now(&path).await;
                    let (page, mut issued) = issued_as("far");
                    issued.list = path;
                    issued.seen = seen;
                    Ok((page, issued))
                },
                std::time::Duration::from_secs(600),
                std::time::Duration::from_secs(3600),
                0,
            )
        };
        assert_eq!(issue("far-revoked").await.status(), 200);
        // (unchanged: kept)
        tokio::time::sleep(KEPT_CHECK * 3).await;
        assert!(kept("far-revoked"));
        // (revoked by another process, e.g. the CLI: dropped within a check)
        corevpn_config::RevocationList::update(&path, |l| l.revoke("far")).unwrap();
        tokio::time::sleep(KEPT_CHECK * 2).await;
        assert!(!kept("far-revoked"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_spent_quick_generate_is_forgotten_once_its_client_is_revoked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked.json");
        let held = |key: &str| {
            ISSUES
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|issues| issues.contains_key(key))
        };
        let issue = |key: String, name: &'static str| {
            let path = path.clone();
            issue_once(
                key,
                async move {
                    let seen = list_stamp_now(&path).await;
                    let (page, mut issued) = issued_as(name);
                    issued.list = path;
                    issued.seen = seen;
                    Ok((page, issued))
                },
                std::time::Duration::from_secs(600),
                std::time::Duration::from_secs(3600),
                0,
            )
        };
        let here = format!("{QUICK_KEY}spent-here");
        let far = format!("{QUICK_KEY}spent-far");
        assert_eq!(issue(here.clone(), "spent-here").await.status(), 200);
        assert_eq!(issue(far.clone(), "spent-far").await.status(), 200);
        assert_eq!(issue("spent-form".into(), "spent-here").await.status(), 200);
        // (posted again, its client revoked from elsewhere just now: issued
        // again at once, never told spent until the issue's next look)
        let now_again = format!("{QUICK_KEY}now-again");
        assert_eq!(sent(issue(now_again.clone(), "now-again").await).await, 200);
        corevpn_config::RevocationList::update(&path, |l| l.revoke("now-again")).unwrap();
        assert_eq!(issue(now_again.clone(), "now-again").await.status(), 200);
        // (revoked from elsewhere within its ten minutes: forgotten at the
        // next check)
        let kept_far = format!("{QUICK_KEY}kept-far");
        assert_eq!(issue(kept_far.clone(), "kept-far").await.status(), 200);
        corevpn_config::RevocationList::update(&path, |l| l.revoke("kept-far")).unwrap();
        tokio::time::sleep(KEPT_CHECK + std::time::Duration::from_secs(1)).await;
        assert!(!held(&kept_far));
        // (past its ten minutes: spent, no longer holding its page)
        tokio::time::sleep(std::time::Duration::from_secs(601)).await;
        let spent = issue(here.clone(), "spent-here").await;
        assert_eq!(spent.status(), 409);
        let bytes = axum::body::to_bytes(spent.into_body(), 1 << 20)
            .await
            .unwrap();
        let page = String::from_utf8_lossy(&bytes);
        assert!(page.contains("Quick Generate form already downloaded"));
        // (its link back to the page it says to open again)
        assert!(page.contains(r#"href="/admin/clients/quick-generate""#));
        // (a New Client form's own words)
        let spent = issue("spent-form".into(), "spent-here").await;
        let bytes = axum::body::to_bytes(spent.into_body(), 1 << 20)
            .await
            .unwrap();
        let page = String::from_utf8_lossy(&bytes);
        assert!(page.contains("is no longer shown"));
        assert!(page.contains(r#"href="/admin/clients/new""#));
        // (spent, its client revoked from elsewhere: posted again, issued
        // again at once)
        let spent_again = format!("{QUICK_KEY}spent-again");
        corevpn_config::RevocationList::update(&path, |l| l.revoke("spent-again")).unwrap();
        // (issued after that revoke, in the new generation, then spent)
        let issue_in = |key: String, name: &'static str, generation: u64| {
            let path = path.clone();
            issue_once(
                key,
                async move {
                    let seen = list_stamp_now(&path).await;
                    let (page, mut issued) = issued_as(name);
                    issued.list = path;
                    issued.seen = seen;
                    issued.generation = generation;
                    Ok((page, issued))
                },
                std::time::Duration::from_secs(600),
                std::time::Duration::from_secs(3600),
                0,
            )
        };
        assert_eq!(
            issue_in(spent_again.clone(), "spent-again", 1)
                .await
                .status(),
            200
        );
        tokio::time::sleep(std::time::Duration::from_secs(601)).await;
        assert_eq!(
            issue_in(spent_again.clone(), "spent-again", 1)
                .await
                .status(),
            409
        );
        corevpn_config::RevocationList::update(&path, |l| l.revoke("spent-again")).unwrap();
        assert_eq!(
            issue_in(spent_again.clone(), "spent-again", 2)
                .await
                .status(),
            200
        );
        // (revoked here: forgotten at once, its page free to issue again)
        let list =
            corevpn_config::RevocationList::update(&path, |l| l.revoke("spent-here")).unwrap();
        drop_revoked_issues(&list, &path);
        assert!(!held(&here));
        // (a New Client form, posted again, still told spent)
        assert!(held("spent-form"));
        // (revoked from elsewhere, e.g. the CLI: forgotten within a check)
        assert!(held(&far));
        corevpn_config::RevocationList::update(&path, |l| l.revoke("spent-far")).unwrap();
        tokio::time::sleep(KEPT_CHECK * 2).await;
        // (looked at far less often once spent, holding no key)
        assert!(held(&far));
        tokio::time::sleep(SPENT_CHECK).await;
        assert!(!held(&far));
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_list_that_could_not_be_read_is_read_again() {
        use std::os::unix::fs::PermissionsExt as _;
        // SAFETY: geteuid has no preconditions
        if unsafe { libc::geteuid() } == 0 {
            // (root reads it whatever its mode)
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked.json");
        corevpn_config::RevocationList::update(&path, |l| l.revoke("shut")).unwrap();
        let mode = |mode: u32| {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o000);
        let kept = || {
            ISSUES
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|issues| issues.get("unread-again").cloned())
                .is_some_and(|issue| {
                    issue
                        .borrow()
                        .as_ref()
                        .is_some_and(|o| o.0 == StatusCode::OK)
                })
        };
        let issued = {
            let path = path.clone();
            issue_once(
                "unread-again".into(),
                async move {
                    let (page, mut issued) = issued_as("shut");
                    issued.list = path;
                    issued.generation = 1;
                    Ok((page, issued))
                },
                std::time::Duration::from_secs(600),
                std::time::Duration::from_secs(3600),
                0,
            )
            .await
        };
        assert_eq!(issued.status(), 200);
        // (unreadable: kept, not known revoked)
        tokio::time::sleep(KEPT_CHECK * 2).await;
        assert!(kept());
        // (readable again, its stamp unchanged (a mode is no part of it):
        // read, and dropped as it revokes it)
        mode(0o644);
        corevpn_config::RevocationList::update(&path, |l| l.revoke("shut")).unwrap();
        let revoked = corevpn_config::RevocationList::load(&path).unwrap();
        assert!(revoked.is_revoked("shut", 1));
        mode(0o000);
        tokio::time::sleep(KEPT_CHECK * 2).await;
        mode(0o644);
        tokio::time::sleep(KEPT_CHECK * 2).await;
        assert!(!kept());
    }

    #[cfg(unix)]
    #[tokio::test(start_paused = true)]
    async fn a_list_with_no_stamp_is_read_once_a_minute() {
        use std::os::unix::fs::PermissionsExt as _;
        // SAFETY: geteuid has no preconditions
        if unsafe { libc::geteuid() } == 0 {
            // (root stats it whatever its directory's mode)
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let lists = dir.path().join("lists");
        std::fs::create_dir(&lists).unwrap();
        let path = lists.join("revoked.json");
        corevpn_config::RevocationList::update(&path, |l| l.revoke("other")).unwrap();
        let mode = |mode: u32| {
            std::fs::set_permissions(&lists, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let reads = || {
            LIST_READS
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|r| r.get(&path).copied())
                .unwrap_or(0)
        };
        mode(0o000);
        let issued = {
            let path = path.clone();
            issue_once(
                "unstamped".into(),
                async move {
                    let (page, mut issued) = issued_as("unstamped");
                    issued.list = path;
                    issued.generation = 1;
                    Ok((page, issued))
                },
                std::time::Duration::from_secs(600),
                std::time::Duration::from_secs(3600),
                0,
            )
            .await
        };
        assert_eq!(sent(issued).await, 200);
        let before = reads();
        // (two minutes of checks every five seconds, its directory
        // unreadable: two or three looks, each trying it twice, never
        // twenty-four)
        tokio::time::sleep(std::time::Duration::from_secs(120)).await;
        let unstamped = reads() - before;
        mode(0o755);
        assert!((2..=6).contains(&unstamped), "{unstamped} reads");
    }

    #[tokio::test]
    async fn an_issue_revoked_as_it_ran_is_told_so_to_the_request_that_started_it() {
        // (another answer, e.g. a double click's, took the first claim;
        // the client revoked while it issued: the request that started the
        // issue downloaded nothing, so it is told revoked, never spent)
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked.json");
        corevpn_config::RevocationList::update(&path, |l| l.revoke("raced")).unwrap();
        let answer = issue_once(
            format!("{QUICK_KEY}raced"),
            async move {
                let (page, mut issued) = issued_as("raced");
                issued.list = path;
                issued.generation = 0;
                issued
                    .shared
                    .delivered
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                Ok((page, issued))
            },
            std::time::Duration::from_secs(600),
            std::time::Duration::from_secs(3600),
            0,
        )
        .await;
        assert_eq!(answer.status(), 409);
        let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .unwrap();
        let page = String::from_utf8_lossy(&bytes);
        assert!(
            page.contains("revoked while its config was being issued"),
            "{page}"
        );
        assert!(page.contains(REVOKED_TITLE), "{page}");
        assert!(!page.contains("Not Issued Again"), "{page}");
    }

    #[tokio::test]
    async fn an_issue_of_another_variant_is_never_served_as_asked_for() {
        // (the second post, its box flipped, comes while the first still
        // issues: told so, never served the first's variant)
        let (go, ready) = tokio::sync::oneshot::channel::<()>();
        let work = |variant: u32| async move {
            let (page, issued) = issued_as("variant");
            issued
                .shared
                .variant
                .store(variant, std::sync::atomic::Ordering::SeqCst);
            Ok((page, issued))
        };
        let key = format!("{QUICK_KEY}variant");
        let first = issue_once_as(
            key.clone(),
            0,
            async move {
                let _ = ready.await;
                work(0).await
            },
            std::time::Duration::from_secs(600),
            std::time::Duration::from_secs(3600),
            0,
        );
        let second = async {
            tokio::task::yield_now().await;
            let answer = issue_once_as(
                key.clone(),
                1,
                work(1),
                std::time::Duration::from_secs(600),
                std::time::Duration::from_secs(3600),
                0,
            );
            let _ = go.send(());
            answer.await
        };
        let (first, second) = tokio::join!(first, second);
        assert_eq!(sent(first).await, 200);
        assert_eq!(second.status(), 409);
        let bytes = axum::body::to_bytes(second.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&bytes).contains("set the other way"));
    }

    #[tokio::test]
    async fn a_revoked_clients_other_variant_is_never_told_to_use_its_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked.json");
        let key = format!("{QUICK_KEY}variant-revoked");
        let issue = |variant: u32, generation: u64| {
            let path = path.clone();
            issue_once_as(
                key.clone(),
                variant,
                async move {
                    let (page, mut issued) = issued_as("variant-revoked");
                    issued.list = path;
                    issued.generation = generation;
                    issued
                        .shared
                        .variant
                        .store(variant, std::sync::atomic::Ordering::SeqCst);
                    Ok((page, issued))
                },
                std::time::Duration::from_secs(600),
                std::time::Duration::from_secs(3600),
                0,
            )
        };
        assert_eq!(sent(issue(0, 0).await).await, 200);
        // (revoked from elsewhere, before the issue's next look: the box
        // flipped, issued again in its own variant, never told to use the
        // revoked config)
        corevpn_config::RevocationList::update(&path, |l| l.revoke("variant-revoked")).unwrap();
        let again = issue(1, 1).await;
        assert_eq!(again.status(), 200);
    }

    #[test]
    fn only_an_answer_soon_after_its_issue_may_be_first() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt.block_on(async {
            let fresh = std::sync::Arc::new(IssueShared::default());
            let _ = fresh.issued_at.set(tokio::time::Instant::now());
            assert!(FirstClaim::new(&fresh).first);
            // (minutes later, e.g. a refreshed page, its first cancelled:
            // never first)
            let stale = std::sync::Arc::new(IssueShared::default());
            let _ = stale.issued_at.set(
                tokio::time::Instant::now() - FIRST_WINDOW - std::time::Duration::from_secs(1),
            );
            assert!(!FirstClaim::new(&stale).first);
        });
    }

    #[tokio::test]
    async fn a_first_answer_cancelled_leaves_the_next_one_first() {
        // (a list that cannot be read, e.g. a directory there: only the
        // first answer serves the page)
        let dir = tempfile::tempdir().unwrap();
        let post = |key: &'static str,
                    hold: Option<tokio::sync::oneshot::Receiver<()>>,
                    shared: std::sync::Arc<IssueShared>| {
            let list = dir.path().to_path_buf();
            issue_once(
                key.into(),
                async move {
                    if let Some(hold) = hold {
                        let _ = hold.await;
                    }
                    Ok((
                        Page::html(zeroize::Zeroizing::new("issued".to_string())),
                        Issued {
                            name: "dave".into(),
                            generation: 0,
                            list,
                            seen: None,
                            shared,
                        },
                    ))
                },
                std::time::Duration::from_secs(60),
                std::time::Duration::from_secs(60),
                0,
            )
        };
        let held = |key: &str| {
            ISSUES
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|issues| issues.contains_key(key))
        };
        // (cancelled while its issue runs, before it claimed to be first)
        let shared = std::sync::Arc::new(IssueShared::default());
        let (release, hold) = tokio::sync::oneshot::channel::<()>();
        let first = tokio::spawn(post("cancelled-first", Some(hold), shared.clone()));
        while !held("cancelled-first") {
            tokio::task::yield_now().await;
        }
        first.abort();
        let _ = first.await;
        let second = tokio::spawn(post("cancelled-first", None, shared.clone()));
        tokio::task::yield_now().await;
        release.send(()).unwrap();
        assert_eq!(sent(second.await.unwrap()).await, 200);
        // (that one made: a later one is not first)
        assert_eq!(post("cancelled-first", None, shared).await.status(), 503);
        // (cancelled once it claimed to be first, e.g. while it reads the
        // list: its claim given up)
        let shared = std::sync::Arc::new(IssueShared::default());
        let first = tokio::spawn(post("cancelled-claim", None, shared.clone()));
        while !shared.delivered.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        first.abort();
        let _ = first.await;
        assert_eq!(
            sent(post("cancelled-claim", None, shared.clone()).await).await,
            200
        );
        assert_eq!(post("cancelled-claim", None, shared).await.status(), 503);
        // (its answer made but never sent, e.g. its connection gone as the
        // page was made: the next one first)
        let shared = std::sync::Arc::new(IssueShared::default());
        drop(post("cancelled-send", None, shared.clone()).await);
        assert_eq!(
            sent(post("cancelled-send", None, shared.clone()).await).await,
            200
        );
        assert_eq!(post("cancelled-send", None, shared).await.status(), 503);
    }

    #[tokio::test]
    async fn a_quick_generate_clicked_twice_issues_once() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_state(dir.path()).config;
        let ca = corevpn_crypto::CertificateAuthority::new("Test CA", "test", 30).unwrap();
        std::fs::write(config.ca_cert_path(), ca.certificate_pem()).unwrap();
        std::fs::write(config.ca_key_path(), ca.private_key_pem()).unwrap();
        let session = csrf::SessionId("quick-twice".into());
        let token = csrf::generate_token(&session.0);
        let post_as = |name: &str, token: String, mobile: bool| {
            quick_generate_download(
                State(test_state(dir.path())),
                axum::Extension(session.clone()),
                Form(QuickGenerateForm {
                    name: name.into(),
                    mobile,
                    csrf_token: token,
                }),
            )
        };
        let post = |name: &str, token: String| post_as(name, token, false);
        let download = |response: Response| async move {
            assert_eq!(response.status(), 200);
            assert!(
                response.headers()[header::CONTENT_DISPOSITION]
                    .to_str()
                    .unwrap()
                    .contains("attachment")
            );
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            String::from_utf8_lossy(&bytes).into_owned()
        };
        let first = download(post("quick-bob", token.clone()).await).await;
        assert!(first.contains("<key>"), "{first}");
        // (a second click: the same download, never a second certificate)
        assert_eq!(
            download(post("quick-bob", token.clone()).await).await,
            first
        );
        // (sent again with Mobile optimized ticked: never a second
        // certificate, nor the other variant served as if asked for: said so)
        let other = post_as("quick-bob", token.clone(), true).await;
        assert_eq!(other.status(), 409);
        let bytes = axum::body::to_bytes(other.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(String::from_utf8_lossy(&bytes).contains("Mobile optimized box set the other way"));
        // (the same page's form for the next client: issued anew)
        let next = download(post("quick-carol", token.clone()).await).await;
        assert_ne!(next, first);
        // (its client revoked, from the clients page, as the Quick Generate
        // page stays open: the same name issued again, in the new
        // generation, never told spent)
        let revoked = revoke_client_by_name(
            State(test_state(dir.path())),
            axum::Extension(session.clone()),
            Form(RevokeByNameForm {
                name: "quick-bob".into(),
                csrf_token: csrf::generate_token(&session.0),
            }),
        )
        .await
        .into_response();
        assert_eq!(
            revoked.headers()[header::LOCATION],
            "/admin/clients?revoked=1"
        );
        let reissued = download(post("quick-bob", token).await).await;
        assert!(reissued.contains("<key>"));
        assert_ne!(reissued, first);
    }

    #[tokio::test]
    async fn a_form_is_spent_while_its_token_is_good_by_the_wall_clock() {
        // (its monotonic time long past, e.g. the wall clock stepped back:
        // still spent, never issued again, until its token's own expiry)
        let expires = csrf::unix_now() + 2;
        let runs = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let post = || {
            let runs = runs.clone();
            issue_once(
                "wall-clock-test".into(),
                async move {
                    runs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok(issued_as("w"))
                },
                std::time::Duration::from_millis(10),
                std::time::Duration::from_millis(20),
                expires,
            )
        };
        assert_eq!(post().await.status(), 200);
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(post().await.status(), 409);
        assert_eq!(runs.load(std::sync::atomic::Ordering::SeqCst), 1);
        // (forgotten once its token has expired)
        let held = || {
            ISSUES
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|issues| issues.contains_key("wall-clock-test"))
        };
        for _ in 0..100 {
            if !held() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(!held());
    }

    #[tokio::test]
    async fn a_first_answer_is_made_once_its_body_is_handed_off() {
        use axum::body::HttpBody as _;
        let shared = std::sync::Arc::new(IssueShared::default());
        let delivered = || shared.delivered.load(std::sync::atomic::Ordering::SeqCst);
        // (dropped unsent, e.g. its request cancelled: the claim given up)
        drop(ClaimedBody {
            bytes: Some(wiped_bytes(b"page")),
            claim: Some(FirstClaim::new(&shared)),
        });
        assert!(!delivered());
        // (its bytes handed off: made, kept once the body is dropped)
        let mut body = ClaimedBody {
            bytes: Some(wiped_bytes(b"page")),
            claim: Some(FirstClaim::new(&shared)),
        };
        assert_eq!(body.size_hint().exact(), Some(4));
        let frame = std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame.into_data().unwrap().as_ref(), b"page");
        drop(body);
        assert!(delivered());
    }

    #[tokio::test]
    async fn a_failed_quick_generate_comes_back_filled_in() {
        let dir = tempfile::tempdir().unwrap();
        let session = csrf::SessionId("quick-failed".into());
        let response = quick_generate_download(
            State(test_state(dir.path())),
            axum::Extension(session.clone()),
            Form(QuickGenerateForm {
                name: "quick-alice".into(),
                mobile: true,
                csrf_token: csrf::generate_token(&session.0),
            }),
        )
        .await;
        // (no CA here: told on the form, as filled in)
        assert_eq!(response.status(), 500);
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        let page = String::from_utf8_lossy(&bytes);
        assert!(page.contains("Nothing was issued"), "{page}");
        assert!(page.contains(r#"value="quick-alice""#), "{page}");
    }

    #[tokio::test]
    async fn an_issue_that_panics_unwatched_is_forgotten() {
        let key = "panic-test".to_string();
        // (its request gone before it ends, e.g. a second click)
        let held = |key: &str| {
            ISSUES
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|issues| issues.contains_key(key))
        };
        let (start, wait) = tokio::sync::oneshot::channel::<()>();
        let first = tokio::spawn(issue_once(
            key.clone(),
            async {
                let _ = wait.await;
                panic!("issuing failed")
            },
            std::time::Duration::from_secs(60),
            std::time::Duration::from_secs(60),
            0,
        ));
        while !held(&key) {
            tokio::task::yield_now().await;
        }
        first.abort();
        let _ = first.await;
        start.send(()).unwrap();
        // (the form posted again: tried again, never a 500 for the panic)
        for _ in 0..1000 {
            if !held(&key) {
                break;
            }
            tokio::task::yield_now().await;
        }
        let again = issue_once(
            key.clone(),
            async { Ok(issued_as("t")) },
            std::time::Duration::from_secs(60),
            std::time::Duration::from_secs(60),
            0,
        )
        .await;
        assert_eq!(again.status(), 200);
    }

    #[tokio::test]
    async fn a_kept_config_needs_a_list_that_says_its_client_stands() {
        let dir = tempfile::tempdir().unwrap();
        let issued = |list: std::path::PathBuf| Issued {
            name: "erin".into(),
            generation: 0,
            list,
            seen: None,
            shared: Default::default(),
        };
        // (the same file as its issue saw, unchanged, is not read again:
        // e.g. one revoking erin's earlier generation, as the issue read)
        let old = dir.path().join("old.json");
        corevpn_config::RevocationList::update(&old, |l| l.revoke("erin")).unwrap();
        let seen = Issued {
            seen: list_stamp(&old),
            ..issued(old.clone())
        };
        if cfg!(unix) {
            assert_eq!(revoked_since(&seen, true).await, Some(false));
            // (a later answer: read, whatever the stamp)
            assert_eq!(revoked_since(&seen, false).await, Some(true));
        }
        // (replaced since, as a save does, even by one with the very same
        // time and size, e.g. one moved in, or stamped by a clock behind:
        // read)
        let moved = dir.path().join("moved.json");
        std::fs::copy(&old, &moved).unwrap();
        let old_time = std::fs::metadata(&old).unwrap().modified().unwrap();
        std::fs::File::options()
            .write(true)
            .open(&moved)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
        assert_eq!(
            std::fs::metadata(&moved).unwrap().len(),
            std::fs::metadata(&old).unwrap().len()
        );
        std::fs::rename(&moved, &old).unwrap();
        assert_eq!(revoked_since(&seen, true).await, Some(true));
        // (none there when it issued, one there now: read)
        let fresh = dir.path().join("fresh.json");
        let unseen = Issued {
            seen: list_stamp(&fresh),
            ..issued(fresh.clone())
        };
        corevpn_config::RevocationList::update(&fresh, |l| l.revoke("erin")).unwrap();
        assert_eq!(revoked_since(&unseen, true).await, Some(true));
        // (none written yet: none revoked)
        assert_eq!(
            revoked_since(&issued(dir.path().join("revoked.json")), true).await,
            Some(false)
        );
        // (one that cannot be read, e.g. a directory there: unknown)
        let unreadable = dir.path().to_path_buf();
        assert_eq!(revoked_since(&issued(unreadable.clone()), true).await, None);
        // (its first answer served, as issued just now; a later one not,
        // until the list can say, the form never told spent)
        let post = || {
            let list = unreadable.clone();
            issue_once(
                "unchecked-test".into(),
                async move {
                    Ok((
                        Page::html(zeroize::Zeroizing::new("issued".to_string())),
                        issued(list),
                    ))
                },
                std::time::Duration::from_secs(60),
                std::time::Duration::from_secs(60),
                0,
            )
        };
        assert_eq!(sent(post().await).await, 200);
        assert_eq!(post().await.status(), 503);
    }

    /// `response`'s status, once its body is read through, as a connection
    /// sends it (a first answer made only so: see [`ClaimedBody`])
    async fn sent(response: Response) -> u16 {
        let status = response.status().as_u16();
        axum::body::to_bytes(response.into_body(), 16 << 20)
            .await
            .unwrap();
        status
    }

    #[tokio::test]
    async fn a_failed_issue_forgets_only_itself() {
        let key = "forget-test".to_string();
        let first = issue_once(
            key.clone(),
            async { Err(error_response(503, "busy")) },
            std::time::Duration::from_secs(60),
            std::time::Duration::from_secs(60),
            0,
        )
        .await;
        assert_eq!(first.status(), 503);
        // (a newer issue under the same key, then an old receiver's forget:
        // the newer one kept)
        let (_sender, old) = tokio::sync::watch::channel::<IssueOutcome>(None);
        let newer = issue_once(
            key.clone(),
            async { Ok(issued_as("t")) },
            std::time::Duration::from_secs(60),
            std::time::Duration::from_secs(60),
            0,
        )
        .await;
        assert_eq!(newer.status(), 200);
        forget_issue(&key, &old);
        assert!(ISSUES.lock().unwrap().as_ref().unwrap().contains_key(&key));
    }

    #[tokio::test]
    async fn a_form_without_an_email_field_means_none() {
        use axum::extract::FromRequest as _;
        let request = axum::http::Request::builder()
            .method("POST")
            .header(
                axum::http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(axum::body::Body::from("name=alice&csrf_token=t&expires=30"))
            .unwrap();
        let Form(form) = Form::<CreateClientForm>::from_request(request, &())
            .await
            .unwrap();
        assert!(form.email.is_empty());
    }

    #[tokio::test]
    async fn a_client_without_an_email_or_with_a_bad_one() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path());
        let session = csrf::SessionId("test-session".into());
        let create = |email: &str| {
            create_client(
                State(state.clone()),
                axum::Extension(session.clone()),
                Form(CreateClientForm {
                    name: "alice".into(),
                    email: email.into(),
                    expires: Some("30".into()),
                    csrf_token: csrf::generate_token("test-session"),
                }),
            )
        };
        // (refused before anything is issued: the form again, as filled in,
        // saying why)
        for bad in ["<>", "josé@example.com", "a@b..c"] {
            let refused = create(bad).await;
            assert_eq!(refused.status(), 400, "{bad}");
            let body = axum::body::to_bytes(refused.into_body(), 1 << 20)
                .await
                .unwrap();
            let body = String::from_utf8_lossy(&body);
            assert!(body.contains("Invalid email address"), "{bad}");
            assert!(body.contains(r#"value="alice""#), "{bad}");
        }
        // (none: issued, with no email)
        corevpn_config::generator::initialize_pki(dir.path(), "vpn.example.com", "Test Org")
            .unwrap();
        assert_eq!(create("").await.status(), 200);
    }

    #[test]
    fn a_certificate_lasts_as_asked_within_the_configured_lifetime() {
        assert_eq!(client_lifetime_days(Some("30"), 365), Some(30));
        assert_eq!(client_lifetime_days(None, 90), Some(90));
        assert_eq!(client_lifetime_days(Some(""), 90), Some(90));
        assert_eq!(client_lifetime_days(Some("400"), 365), None);
        assert_eq!(client_lifetime_days(Some("0"), 365), None);
        assert_eq!(client_lifetime_days(Some("abc"), 365), None);
    }

    #[tokio::test]
    async fn an_empty_sessions_page_says_why() {
        let dir = tempfile::tempdir().unwrap();
        let page = sessions_list(State(test_state(dir.path()))).await;
        assert!(page.0.contains("cannot yet"));
    }

    #[tokio::test]
    async fn a_listed_session_gets_no_banner() {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path());
        {
            let sessions = state.session_manager.read();
            let mut session = sessions
                .create_session("192.0.2.1".parse().unwrap(), 1194)
                .unwrap();
            session.state = corevpn_core::SessionState::Active;
            sessions.update_session(session).unwrap();
        }
        let page = sessions_list(State(state)).await;
        assert!(
            !page.0.contains("role=\"status\""),
            "a banner over a listed session"
        );
        assert!(page.0.contains("192.0.2.1"));
        assert!(
            !page.0.contains("/disconnect"),
            "a Disconnect that ends nothing"
        );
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
                expires: Some("90".into()),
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
        // (no per-client route: the web UI lists no clients to act on)
        for path in [
            "/admin/clients/alice/download",
            "/admin/clients/alice/revoke",
        ] {
            let post = axum::http::Request::builder()
                .method("POST")
                .uri(path)
                .body(axum::body::Body::empty())
                .unwrap();
            assert_eq!(
                router.clone().oneshot(post).await.unwrap().status(),
                404,
                "{path}"
            );
        }
        let health = router.clone().oneshot(get("/health")).await.unwrap();
        assert_eq!(health.status(), 200);
        // (the legacy XSS auditor turned off, never asked to block)
        assert_eq!(health.headers()["x-xss-protection"], "0");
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
            // (no script inline or from a CDN: only the web UI's own)
            let csp = csp.unwrap().to_str().unwrap();
            assert!(csp.contains("script-src 'self';"), "{csp}");
            assert!(
                !csp.contains("unsafe-inline") && !csp.contains("https:"),
                "{csp}"
            );
            assert_eq!(
                response
                    .headers()
                    .get(axum::http::header::CACHE_CONTROL)
                    .map(|v| v.to_str().unwrap()),
                Some("no-store"),
                "{uri}"
            );
        }
        // (the stylesheet and script outside the login, as the 404 page uses
        // them; kept by the browser only at this build's version)
        let version = templates::asset_version();
        for uri in ["/static/app.css", "/static/app.js"] {
            let cache = |response: Response| {
                response.headers()[axum::http::header::CACHE_CONTROL]
                    .to_str()
                    .unwrap()
                    .to_string()
            };
            let bare = router.clone().oneshot(get(uri)).await.unwrap();
            assert_eq!(bare.status(), 200, "{uri}");
            assert_eq!(cache(bare), "no-store");
            let versioned = format!("{uri}?v={version}");
            let at = router.clone().oneshot(get(&versioned)).await.unwrap();
            assert_eq!(at.status(), 200, "{uri}");
            assert!(cache(at).contains("immutable"), "{uri}");
            let stale = format!("{uri}?v=0");
            assert_eq!(
                cache(router.clone().oneshot(get(&stale)).await.unwrap()),
                "no-store"
            );
        }
        let page = String::from_utf8(
            axum::body::to_bytes(
                router
                    .clone()
                    .oneshot(get("/nonexistent"))
                    .await
                    .unwrap()
                    .into_body(),
                1 << 20,
            )
            .await
            .unwrap()
            .to_vec(),
        )
        .unwrap();
        assert!(
            page.contains(&format!("/static/app.css?v={version}")),
            "{page}"
        );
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
    fn every_post_route_is_a_form_the_cookie_check_knows() {
        // (the router's POST routes, read from its source: each must be in
        // csrf::FORM_POSTS, else a post without the cookie reaches a handler
        // that can never accept it)
        let source = include_str!("routes.rs");
        let start = source.find("pub fn create_router").unwrap();
        let body = &source[start..start + source[start..].find("\n}\n").unwrap()];
        let mut posted = Vec::new();
        let mut rest = body;
        while let Some(at) = rest.find("post(") {
            let before = &rest[..at];
            let path_end = before.rfind('"').unwrap();
            let path_start = before[..path_end].rfind('"').unwrap() + 1;
            posted.push(&before[path_start..path_end]);
            rest = &rest[at + "post(".len()..];
        }
        let mut known: Vec<&str> = csrf::FORM_POSTS.iter().map(|(p, _)| *p).collect();
        posted.sort_unstable();
        known.sort_unstable();
        assert_eq!(posted, known);
    }

    #[test]
    fn the_clients_page_offers_revocation() {
        let page = super::templates::clients_list("token<1>", None);
        assert!(page.contains(r#"action="/admin/clients/revoke""#));
        // (and says why it lists none, offering no per-client action)
        assert!(page.contains("keeps no record of the clients"));
        assert!(!page.contains("/download\"") && !page.contains("<table"));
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

    /// Whether `css` has a rule for the class `escaped` (as a selector
    /// writes it), never one merely starting with it (e.g. `.shadow` in
    /// `.shadow-lg`)
    fn styled(css: &str, escaped: &str) -> bool {
        let selector = format!(".{escaped}");
        css.match_indices(&selector).any(|(at, _)| {
            css[at + selector.len()..].chars().next().is_none_or(|c| {
                matches!(c, '{' | ':' | ',' | ' ' | '>' | '+' | '~' | '.' | '[' | ')')
            })
        })
    }

    #[test]
    fn a_class_is_styled_only_by_its_own_rule() {
        assert!(styled(".shadow{x}", "shadow"));
        assert!(styled(".a,.shadow:hover{x}", "shadow"));
        assert!(!styled(".shadow-lg{x}", "shadow"));
        assert!(!styled(".shadow\\/50{x}", "shadow"));
    }

    #[test]
    fn every_class_is_styled() {
        // (app.css built from the classes the pages use: one added since,
        // unstyled, says to rebuild it, as assets/app.src.css says how)
        let css = templates::APP_CSS;
        let sources = [include_str!("templates.rs"), include_str!("routes.rs")];
        let mut missing = Vec::new();
        for source in sources {
            for attr in source.split("class=\"").skip(1) {
                let Some((classes, _)) = attr.split_once('"') else {
                    continue;
                };
                for class in classes.split_whitespace() {
                    // (a placeholder, or a class of no style of its own: the
                    // ones app.src.css names, which are in app.css too)
                    if class.contains('{') || class.contains('\\') {
                        continue;
                    }
                    let escaped: String = class
                        .chars()
                        .flat_map(|c| {
                            let escape = !(c.is_ascii_alphanumeric() || c == '-' || c == '_');
                            escape.then_some('\\').into_iter().chain(std::iter::once(c))
                        })
                        .collect();
                    if !styled(css, &escaped) {
                        missing.push(class.to_string());
                    }
                }
            }
        }
        // (and those put together in code)
        for class in templates::CODE_CLASSES
            .iter()
            .flat_map(|c| c.split_whitespace())
        {
            let escaped: String = class
                .chars()
                .flat_map(|c| {
                    let escape = !(c.is_ascii_alphanumeric() || c == '-' || c == '_');
                    escape.then_some('\\').into_iter().chain(std::iter::once(c))
                })
                .collect();
            if !styled(css, &escaped) {
                missing.push(class.to_string());
            }
        }
        missing.sort();
        missing.dedup();
        assert!(missing.is_empty(), "rebuild app.css: unstyled {missing:?}");
    }

    #[test]
    fn no_page_runs_a_script_inline() {
        let templates = include_str!("templates.rs");
        assert_eq!(templates.matches("<script").count(), 1);
        assert!(templates.contains(r#"<script src="/static/app.js?v={v}" defer></script>"#));
        for handler in [
            " onsubmit=",
            " onclick=",
            " onload=",
            " onchange=",
            "javascript:",
        ] {
            assert!(!templates.contains(handler), "{handler}");
        }
        assert!(!templates.contains("<style"));
        assert!(!templates.contains("cdn.") && !templates.contains("https://fonts."));
    }

    #[tokio::test]
    async fn the_pages_own_files_are_served_as_such() {
        for (response, kind) in [
            (app_css().await, "text/css"),
            (app_js().await, "text/javascript"),
        ] {
            assert_eq!(response.status(), 200);
            let served = response.headers()[header::CONTENT_TYPE].to_str().unwrap();
            assert!(served.starts_with(kind), "{served}");
        }
        let js = templates::APP_JS;
        assert!(js.contains("data-confirm") && js.contains("data-auto-download"));
    }
}

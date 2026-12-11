//! HTML Templates for CoreVPN Web UI
//!
//! Styled with Tailwind CSS, built into `assets/app.css` (see
//! `assets/app.src.css`), which the web UI serves itself with `assets/app.js`.

/// Room [`base`] leaves for its own text, around the title and content
const BASE_ROOM: usize = 2048;

/// Base HTML template, with the web UI's own stylesheet and script
/// (written at its final size, never grown: no copy of `content`, e.g. a
/// client's private key, left behind by a reallocation)
pub fn base(title: &str, content: &str) -> String {
    use std::fmt::Write as _;
    let mut page = String::with_capacity(title.len() + content.len() + BASE_ROOM);
    let _ = write!(
        page,
        r##"<!DOCTYPE html>
<html lang="en" class="h-full">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{title} | CoreVPN</title>
    <link href="/static/app.css?v={v}" rel="stylesheet">
    <script src="/static/app.js?v={v}" defer></script>
</head>
<body class="h-full text-void-100 antialiased scanline grid-bg">
    <div class="min-h-full">
        {content}
    </div>
</body>
</html>"##,
        title = title,
        content = content,
        v = asset_version(),
    );
    page
}

/// The pages' stylesheet, built from `assets/app.src.css`
pub(crate) const APP_CSS: &str = include_str!("assets/app.css");

/// The pages' script (no page runs one inline)
pub(crate) const APP_JS: &str = include_str!("assets/app.js");

/// This build's version of [`APP_CSS`] and [`APP_JS`], in their links: a
/// browser keeps them for good, each change linked anew
pub(crate) fn asset_version() -> &'static str {
    static VERSION: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        // (a digest of the bytes alone, the same from any build of them,
        // whatever its compiler)
        use sha2::Digest;
        let mut digest = sha2::Sha256::new();
        digest.update(APP_CSS);
        digest.update([0]);
        digest.update(APP_JS);
        digest.finalize()[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    });
    &VERSION
}

/// Navigation component
pub fn nav(active: &str) -> String {
    let nav_items = [
        (
            "dashboard",
            "Dashboard",
            "/admin",
            r#"<path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 5a1 1 0 011-1h14a1 1 0 011 1v2a1 1 0 01-1 1H5a1 1 0 01-1-1V5zM4 13a1 1 0 011-1h6a1 1 0 011 1v6a1 1 0 01-1 1H5a1 1 0 01-1-1v-6zM16 13a1 1 0 011-1h2a1 1 0 011 1v6a1 1 0 01-1 1h-2a1 1 0 01-1-1v-6z"/>"#,
        ),
        (
            "clients",
            "Clients",
            "/admin/clients",
            r#"<path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 4.354a4 4 0 110 5.292M15 21H3v-1a6 6 0 0112 0v1zm0 0h6v-1a6 6 0 00-9-5.197M13 7a4 4 0 11-8 0 4 4 0 018 0z"/>"#,
        ),
        (
            "sessions",
            "Sessions",
            "/admin/sessions",
            r#"<path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8.111 16.404a5.5 5.5 0 017.778 0M12 20h.01m-7.08-7.071c3.904-3.905 10.236-3.905 14.141 0M1.394 9.393c5.857-5.857 15.355-5.857 21.213 0"/>"#,
        ),
        (
            "settings",
            "Settings",
            "/admin/settings",
            r#"<path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z"/><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/>"#,
        ),
    ];

    let mut items_html = String::new();
    for (id, label, href, icon) in nav_items {
        let is_active = active == id;
        let active_class = if is_active { NAV_ACTIVE } else { NAV_OTHER };

        items_html.push_str(&format!(
            r#"<a href="{href}" class="flex items-center gap-3 px-4 py-3 {active_class} transition-all">
                <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">{icon}</svg>
                <span class="font-medium">{label}</span>
            </a>"#,
            href=href, active_class=active_class, icon=icon, label=label
        ));
    }

    format!(
        r#"
        <aside class="fixed left-0 top-0 h-full w-64 glass border-r border-void-700/30 z-40">
            <div class="p-6 border-b border-void-700/30">
                <div class="flex items-center gap-3">
                    <div class="w-10 h-10 rounded-lg bg-gradient-to-br from-neon-green to-cyber-600 flex items-center justify-center glow-green">
                        <svg class="w-6 h-6 text-void-950" fill="currentColor" viewBox="0 0 24 24">
                            <path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5"/>
                        </svg>
                    </div>
                    <div>
                        <h1 class="text-lg font-bold text-neon-green text-glow">CoreVPN</h1>
                        <p class="text-xs text-void-500 font-mono">v{version}</p>
                    </div>
                </div>
            </div>
            <nav class="py-4 space-y-1">
                {items_html}
            </nav>
            <div class="absolute bottom-0 left-0 right-0 p-4 border-t border-void-700/30">
                <div class="text-xs text-void-500">
                    <span>CoreVPN web UI</span>
                </div>
            </div>
        </aside>
    "#,
        items_html = items_html,
        // (this build's own, never a number written by hand)
        version = env!("CARGO_PKG_VERSION"),
    )
}

/// Dashboard page
pub fn dashboard(
    uptime: &str,
    public_host: &str,
    port: u16,
    protocol: &str,
    subnet: &str,
) -> String {
    let content = format!(
        r##"
        {nav}
        <main class="ml-64 p-8">
            <header class="mb-8">
                <h1 class="text-3xl font-bold text-void-50">Dashboard</h1>
                <p class="text-void-400 mt-1">Server overview and real-time statistics</p>
            </header>

            <!-- Stats Grid -->
            <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6 mb-8">
                <div class="stat-card glass rounded-xl p-6 glow-green">
                    <div class="flex items-center justify-between">
                        <div>
                            <p class="text-void-400 text-sm font-medium">Active Clients</p>
                            <p class="text-3xl font-bold text-neon-green mt-1">—</p>
                            <p class="text-xs text-void-500 mt-1">Not yet reported by the VPN server</p>
                        </div>
                        <div class="w-12 h-12 rounded-lg bg-neon-green/10 flex items-center justify-center">
                            <svg class="w-6 h-6 text-neon-green" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 4.354a4 4 0 110 5.292M15 21H3v-1a6 6 0 0112 0v1zm0 0h6v-1a6 6 0 00-9-5.197M13 7a4 4 0 11-8 0 4 4 0 018 0z"/>
                            </svg>
                        </div>
                    </div>
                    <p class="text-xs text-void-500 mt-3">Connected right now</p>
                </div>

                <div class="stat-card glass rounded-xl p-6 glow-blue">
                    <div class="flex items-center justify-between">
                        <div>
                            <p class="text-void-400 text-sm font-medium">Total Connections</p>
                            <p class="text-3xl font-bold text-neon-blue mt-1">—</p>
                            <p class="text-xs text-void-500 mt-1">Not yet reported by the VPN server</p>
                        </div>
                        <div class="w-12 h-12 rounded-lg bg-neon-blue/10 flex items-center justify-center">
                            <svg class="w-6 h-6 text-neon-blue" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 10V3L4 14h7v7l9-11h-7z"/>
                            </svg>
                        </div>
                    </div>
                    <p class="text-xs text-void-500 mt-3">Since server start</p>
                </div>

                <div class="stat-card glass rounded-xl p-6">
                    <div class="flex items-center justify-between">
                        <div>
                            <p class="text-void-400 text-sm font-medium">Data Received</p>
                            <p class="text-3xl font-bold text-void-100 mt-1">—</p>
                            <p class="text-xs text-void-500 mt-1">Not yet reported by the VPN server</p>
                        </div>
                        <div class="w-12 h-12 rounded-lg bg-neon-purple/10 flex items-center justify-center">
                            <svg class="w-6 h-6 text-neon-purple" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 14l-7 7m0 0l-7-7m7 7V3"/>
                            </svg>
                        </div>
                    </div>
                    <p class="text-xs text-void-500 mt-3">Total bytes downloaded</p>
                </div>

                <div class="stat-card glass rounded-xl p-6">
                    <div class="flex items-center justify-between">
                        <div>
                            <p class="text-void-400 text-sm font-medium">Data Sent</p>
                            <p class="text-3xl font-bold text-void-100 mt-1">—</p>
                            <p class="text-xs text-void-500 mt-1">Not yet reported by the VPN server</p>
                        </div>
                        <div class="w-12 h-12 rounded-lg bg-neon-yellow/10 flex items-center justify-center">
                            <svg class="w-6 h-6 text-neon-yellow" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 10l7-7m0 0l7 7m-7-7v18"/>
                            </svg>
                        </div>
                    </div>
                    <p class="text-xs text-void-500 mt-3">Total bytes uploaded</p>
                </div>
            </div>

            <!-- Server Info & Quick Actions -->
            <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
                <!-- Server Info -->
                <div class="lg:col-span-2 glass rounded-xl p-6">
                    <h2 class="text-lg font-semibold text-void-50 mb-4">Server Configuration</h2>
                    <div class="grid grid-cols-2 gap-4">
                        <div class="bg-void-900/50 rounded-lg p-4">
                            <p class="text-void-500 text-xs uppercase tracking-wider mb-1">Public Host</p>
                            <p class="text-void-100 font-mono">{public_host}</p>
                        </div>
                        <div class="bg-void-900/50 rounded-lg p-4">
                            <p class="text-void-500 text-xs uppercase tracking-wider mb-1">Port / Protocol</p>
                            <p class="text-void-100 font-mono">{port}/{protocol}</p>
                        </div>
                        <div class="bg-void-900/50 rounded-lg p-4">
                            <p class="text-void-500 text-xs uppercase tracking-wider mb-1">VPN Subnet</p>
                            <p class="text-void-100 font-mono">{subnet}</p>
                        </div>
                        <div class="bg-void-900/50 rounded-lg p-4">
                            <p class="text-void-500 text-xs uppercase tracking-wider mb-1">Uptime</p>
                            <p class="text-neon-green font-mono">{uptime}</p>
                        </div>
                    </div>
                </div>

                <!-- Quick Actions -->
                <div class="glass rounded-xl p-6">
                    <h2 class="text-lg font-semibold text-void-50 mb-4">Quick Actions</h2>
                    <div class="space-y-3">
                        <a href="/admin/clients/quick-generate" class="flex items-center gap-3 p-3 rounded-lg bg-neon-green/10 text-neon-green hover:bg-neon-green/20 transition-all group">
                            <svg class="w-5 h-5 group-hover:scale-110 transition-transform" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4"/>
                            </svg>
                            <span class="font-medium">Quick Generate .ovpn</span>
                        </a>
                        <a href="/admin/clients/new" class="flex items-center gap-3 p-3 rounded-lg bg-void-800/50 text-void-300 hover:bg-void-700/50 hover:text-void-100 transition-all group">
                            <svg class="w-5 h-5 group-hover:scale-110 transition-transform" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M18 9v3m0 0v3m0-3h3m-3 0h-3m-2-5a4 4 0 11-8 0 4 4 0 018 0zM3 20a6 6 0 0112 0v1H3v-1z"/>
                            </svg>
                            <span class="font-medium">Add Tracked Client</span>
                        </a>
                        <a href="/admin/sessions" class="flex items-center gap-3 p-3 rounded-lg bg-void-800/50 text-void-300 hover:bg-void-700/50 hover:text-void-100 transition-all group">
                            <svg class="w-5 h-5 group-hover:scale-110 transition-transform" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8.111 16.404a5.5 5.5 0 017.778 0M12 20h.01m-7.08-7.071c3.904-3.905 10.236-3.905 14.141 0M1.394 9.393c5.857-5.857 15.355-5.857 21.213 0"/>
                            </svg>
                            <span class="font-medium">View Sessions</span>
                        </a>
                        <a href="/admin/settings" class="flex items-center gap-3 p-3 rounded-lg bg-void-800/50 text-void-300 hover:bg-void-700/50 hover:text-void-100 transition-all group">
                            <svg class="w-5 h-5 group-hover:scale-110 transition-transform" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 6V4m0 2a2 2 0 100 4m0-4a2 2 0 110 4m-6 8a2 2 0 100-4m0 4a2 2 0 110-4m0 4v2m0-6V4m6 6v10m6-2a2 2 0 100-4m0 4a2 2 0 110-4m0 4v2m0-6V4"/>
                            </svg>
                            <span class="font-medium">Server Settings</span>
                        </a>
                    </div>
                </div>
            </div>
        </main>
    "##,
        nav = nav("dashboard"),
        public_host = html_escape(public_host),
        port = port,
        protocol = html_escape(&protocol.to_uppercase()),
        subnet = html_escape(subnet),
        uptime = uptime,
    );

    base("Dashboard", &content)
}

/// Clients list page
pub fn clients_list(csrf_token: &str, notice: Option<&Notice>) -> String {
    let content = format!(
        r##"
        {nav}
        <main class="ml-64 p-8">
            <header class="mb-8 flex items-center justify-between">
                <div>
                    <h1 class="text-3xl font-bold text-void-50">Clients</h1>
                    <p class="text-void-400 mt-1">Issue and revoke VPN client configurations</p>
                </div>
                <div class="flex items-center gap-3">
                    <a href="/admin/clients/quick-generate" class="flex items-center gap-2 px-4 py-2 bg-neon-blue/10 text-neon-blue rounded-lg font-medium hover:bg-neon-blue/20 transition-colors">
                        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4"/>
                        </svg>
                        Quick .ovpn
                    </a>
                    <a href="/admin/clients/new" class="flex items-center gap-2 px-4 py-2 bg-neon-green text-void-950 rounded-lg font-medium hover:bg-neon-green/90 transition-colors glow-green">
                        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 6v6m0 0v6m0-6h6m-6 0H6"/>
                        </svg>
                        Add Client
                    </a>
                </div>
            </header>
            {notice}

            <form action="/admin/clients/revoke" method="POST" class="glass rounded-xl p-6 mb-6 flex items-end gap-3" data-confirm="Revoke every certificate issued to this client?">
                <input type="hidden" name="csrf_token" value="{csrf_token}">
                <label class="flex-1">
                    <span class="block text-sm font-medium text-void-300 mb-2">Revoke a client (exact certificate name)</span>
                    <input type="text" name="name" required class="w-full px-4 py-2 rounded-lg bg-void-900/50 border border-void-700/50 text-void-100" placeholder="alice">
                </label>
                <button type="submit" class="px-4 py-2 rounded-lg bg-neon-pink/10 text-neon-pink font-medium hover:bg-neon-pink/20 transition-colors">Revoke</button>
            </form>

            {unlisted}
        </main>
    "##,
        nav = nav("clients"),
        unlisted = Notice::Info(CLIENTS_UNLISTED).html(),
        notice = notice.map(Notice::html).unwrap_or_default(),
        csrf_token = html_escape(csrf_token),
    );

    base("Clients", &content)
}

/// Why the Clients page lists no clients
const CLIENTS_UNLISTED: &str = "The web UI keeps no record of the clients it issues, so none \
                                is listed here. Issue one with Add Client or Quick .ovpn (a \
                                new config for a name issued before), and revoke one by its \
                                exact certificate name above.";

/// The outcome of an action, shown as a banner on the page it redirects to
pub enum Notice {
    /// The action succeeded
    Success(&'static str),
    /// The action failed
    Error(&'static str),
    /// Something to know
    Info(&'static str),
}

/// A success notice's classes
const NOTICE_SUCCESS: &str = "bg-neon-green/10 text-neon-green";
/// An error notice's classes
const NOTICE_ERROR: &str = "bg-neon-pink/10 text-neon-pink";
/// An information notice's classes
const NOTICE_INFO: &str = "bg-void-800/50 text-void-300";
/// The navigation's classes for the page shown
const NAV_ACTIVE: &str = "bg-neon-green/10 text-neon-green border-l-2 border-neon-green";
/// The navigation's classes for the other pages
const NAV_OTHER: &str =
    "text-void-400 hover:text-void-100 hover:bg-void-800/50 border-l-2 border-transparent";

/// Every class the pages put together in code, never written out in an
/// HTML class attribute: for the check that app.css styles them
#[cfg(test)]
pub(crate) const CODE_CLASSES: &[&str] = &[
    NOTICE_SUCCESS,
    NOTICE_ERROR,
    NOTICE_INFO,
    NAV_ACTIVE,
    NAV_OTHER,
];

impl Notice {
    fn html(&self) -> String {
        // (an outcome a live region, read out as it shows; standing
        // information, e.g. what the Clients page cannot list, never one)
        let (class, role, text) = match self {
            Notice::Success(text) => (NOTICE_SUCCESS, r#" role="status""#, text),
            Notice::Error(text) => (NOTICE_ERROR, r#" role="status""#, text),
            Notice::Info(text) => (NOTICE_INFO, "", text),
        };
        format!(
            r#"<div{role} class="mb-6 px-4 py-3 rounded-lg font-medium {class}">{}</div>"#,
            html_escape(text)
        )
    }
}

/// The page a form posted without the browser's session cookie gets
/// (see `csrf::session_middleware`): `why` (e.g.
/// [`super::routes::COOKIE_SWITCHED`]), and a link to the form's page
/// `form_page`, which sets one
pub fn cookie_refused(form_page: &str, why: &'static str) -> String {
    let content = format!(
        r##"
        {nav}
        <main class="ml-64 p-8">
            {notice}
            <a href="{form_page}" class="text-neon-green">Back to the form</a>
        </main>
    "##,
        nav = nav("clients"),
        notice = Notice::Error(why).html(),
        form_page = html_escape(form_page),
    );
    base("Form refused", &content)
}

/// The expiry a refused New Client form comes back with when its own was
/// refused: none, the admin to choose again
pub const EXPIRY_UNCHOSEN: u32 = u32::MAX;

/// The New Client form's expiry choices: those within `most_days` (the
/// configured certificate lifetime), led by it if it is none of them
fn expiry_options(most_days: u32, selected: u32) -> String {
    const CHOICES: [(u32, &str); 5] = [
        (365, "1 Year"),
        (180, "6 Months"),
        (90, "3 Months"),
        (30, "30 Days"),
        (7, "7 Days"),
    ];
    let days_label = |days: u32| {
        let unit = if days == 1 { "Day" } else { "Days" };
        format!("{days} {unit}")
    };
    // (every choice, longest first)
    let mut choices: Vec<(u32, String)> = CHOICES
        .iter()
        .filter(|(days, _)| *days <= most_days)
        .map(|(days, label)| (*days, (*label).to_string()))
        .collect();
    if !CHOICES.iter().any(|(days, _)| *days == most_days) {
        choices.push((most_days, format!("{} (the most)", days_label(most_days))));
    }
    // (a choice a refused form came with that none above is, e.g. one a
    // script posted, kept in its place, never silently swapped for another)
    if (1..most_days).contains(&selected) && !choices.iter().any(|(days, _)| *days == selected) {
        choices.push((selected, days_label(selected)));
    }
    choices.sort_by_key(|(days, _)| std::cmp::Reverse(*days));
    let mut options = String::new();
    // (a refused one: none chosen, so the browser asks for a choice)
    if selected == EXPIRY_UNCHOSEN {
        options.push_str(r#"<option value="" selected disabled>Choose an expiry</option>"#);
    }
    for (days, label) in choices {
        let chosen = if days == selected { " selected" } else { "" };
        options.push_str(&format!(
            r#"<option value="{days}"{chosen}>{label}</option>"#
        ));
    }
    options
}

/// New client form
pub fn new_client(
    csrf_token: &str,
    most_days: u32,
    notice: Option<&Notice>,
    name: &str,
    email: &str,
    expires: u32,
) -> String {
    // Escaped once for every form below (format! captures it by name)
    let csrf_token = &html_escape(csrf_token);
    let expiry_options = expiry_options(most_days, expires);
    let content = format!(
        r##"
        {nav}
        <main class="ml-64 p-8">
            <header class="mb-8">
                <a href="/admin/clients" class="inline-flex items-center gap-2 text-void-400 hover:text-void-100 transition-colors mb-4">
                    <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 19l-7-7 7-7"/>
                    </svg>
                    Back to Clients
                </a>
                <h1 class="text-3xl font-bold text-void-50">Add New Client</h1>
                <p class="text-void-400 mt-1">Generate a new VPN client configuration</p>
            </header>
            {notice}

            <div class="max-w-2xl">
                <form action="/admin/clients" method="POST" class="glass rounded-xl p-8 space-y-6">
                    <input type="hidden" name="csrf_token" value="{csrf_token}">
                    <div>
                        <label for="name" class="block text-sm font-medium text-void-300 mb-2">Client Name</label>
                        <input type="text" id="name" name="name" required value="{name}"
                            class="w-full px-4 py-3 bg-void-900/50 border border-void-700/50 rounded-lg text-void-100 placeholder-void-500 focus:outline-hidden focus:border-neon-green focus:ring-1 focus:ring-neon-green transition-colors"
                            placeholder="e.g., johns-laptop">
                        <p class="text-xs text-void-500 mt-1">Used in the certificate common name</p>
                    </div>

                    <div>
                        <label for="email" class="block text-sm font-medium text-void-300 mb-2">Email Address (optional)</label>
                        <input type="email" id="email" name="email" value="{email}" maxlength="254"
                            class="w-full px-4 py-3 bg-void-900/50 border border-void-700/50 rounded-lg text-void-100 placeholder-void-500 focus:outline-hidden focus:border-neon-green focus:ring-1 focus:ring-neon-green transition-colors"
                            placeholder="user@example.com">
                        <p class="text-xs text-void-500 mt-1">Optional: put in the certificate, for your own reference (nothing checks it); at most 64 characters before the @ and 254 in all</p>
                    </div>

                    <div>
                        <label class="block text-sm font-medium text-void-300 mb-2">Expiration</label>
                        <select name="expires" required class="w-full px-4 py-3 bg-void-900/50 border border-void-700/50 rounded-lg text-void-100 focus:outline-hidden focus:border-neon-green focus:ring-1 focus:ring-neon-green transition-colors">
                            {expiry_options}
                        </select>
                    </div>

                    <div class="pt-4 flex items-center gap-4">
                        <button type="submit" class="flex-1 px-6 py-3 bg-neon-green text-void-950 rounded-lg font-semibold hover:bg-neon-green/90 transition-colors glow-green">
                            Create Client
                        </button>
                        <a href="/admin/clients" class="px-6 py-3 bg-void-800/50 text-void-300 rounded-lg font-medium hover:bg-void-700/50 hover:text-void-100 transition-colors">
                            Cancel
                        </a>
                    </div>
                </form>
            </div>
        </main>
    "##,
        nav = nav("clients"),
        notice = notice.map(Notice::html).unwrap_or_default(),
        name = html_escape(name),
        email = html_escape(email),
    );

    base("Add Client", &content)
}

/// Sessions list page
pub fn sessions_list(sessions: &[SessionInfo], notice: Option<&Notice>) -> String {
    let mut rows = String::new();

    if sessions.is_empty() {
        rows = r#"
            <tr>
                <td colspan="5" class="px-6 py-12 text-center text-void-500">
                    <svg class="w-12 h-12 mx-auto mb-4 text-void-600" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8.111 16.404a5.5 5.5 0 017.778 0M12 20h.01m-7.08-7.071c3.904-3.905 10.236-3.905 14.141 0M1.394 9.393c5.857-5.857 15.355-5.857 21.213 0"/>
                    </svg>
                    <p class="font-medium">No sessions listed</p>
                </td>
            </tr>
        "#.to_string();
    } else {
        for session in sessions {
            rows.push_str(&format!(
                r#"
                <tr class="border-b border-void-800/50 hover:bg-void-800/30 transition-colors">
                    <td class="px-6 py-4">
                        <div class="flex items-center gap-3">
                            <span class="w-2 h-2 rounded-full bg-neon-green animate-pulse"></span>
                            <span class="font-medium text-void-100">{client}</span>
                        </div>
                    </td>
                    <td class="px-6 py-4 text-void-400 font-mono text-sm">{vpn_ip}</td>
                    <td class="px-6 py-4 text-void-400 font-mono text-sm">{real_ip}</td>
                    <td class="px-6 py-4 text-void-400 text-sm">{connected_at}</td>
                    <td class="px-6 py-4 text-void-400 text-sm">{data_usage}</td>
                </tr>
            "#,
                client = html_escape(&session.client_name),
                vpn_ip = html_escape(&session.vpn_ip),
                real_ip = html_escape(&session.real_ip),
                connected_at = html_escape(&session.connected_at),
                data_usage = html_escape(&session.data_usage),
            ));
        }
    }

    let content = format!(
        r##"
        {nav}
        <main class="ml-64 p-8">
            <header class="mb-8">
                <h1 class="text-3xl font-bold text-void-50">Active Sessions</h1>
                <p class="text-void-400 mt-1">Sessions the web UI can see (not yet the VPN server's)</p>
            </header>
            {notice}

            <div class="glass rounded-xl overflow-hidden">
                <table class="w-full">
                    <thead class="bg-void-900/50 border-b border-void-700/30">
                        <tr>
                            <th class="px-6 py-4 text-left text-xs font-semibold text-void-400 uppercase tracking-wider">Client</th>
                            <th class="px-6 py-4 text-left text-xs font-semibold text-void-400 uppercase tracking-wider">VPN IP</th>
                            <th class="px-6 py-4 text-left text-xs font-semibold text-void-400 uppercase tracking-wider">Real IP</th>
                            <th class="px-6 py-4 text-left text-xs font-semibold text-void-400 uppercase tracking-wider">Connected</th>
                            <th class="px-6 py-4 text-left text-xs font-semibold text-void-400 uppercase tracking-wider">Data Usage</th>
                        </tr>
                    </thead>
                    <tbody>
                        {rows}
                    </tbody>
                </table>
            </div>
        </main>
    "##,
        nav = nav("sessions"),
        notice = notice.map(Notice::html).unwrap_or_default(),
        rows = rows,
    );

    base("Sessions", &content)
}

/// Settings page
#[allow(clippy::too_many_arguments)] // Template render fn; args mirror template fields.
pub fn settings(
    public_host: &str,
    port: u16,
    protocol: &str,
    subnet: &str,
    max_clients: u32,
    oauth_enabled: bool,
    oauth_provider: Option<&str>,
    tls_auth: bool,
) -> String {
    let oauth_status = if oauth_enabled {
        format!(
            r#"<span class="text-neon-green">Enabled ({provider})</span>"#,
            provider = html_escape(oauth_provider.unwrap_or("unknown"))
        )
    } else {
        r#"<span class="text-void-400">Disabled</span>"#.to_string()
    };

    // (as the config says: the generator leaves tls-auth out when it is off)
    let tls_auth_status = if tls_auth {
        r#"<span class="text-neon-green">Enabled</span>"#
    } else {
        r#"<span class="text-void-500">Disabled</span>"#
    };
    let content = format!(
        r##"
        {nav}
        <main class="ml-64 p-8">
            <header class="mb-8">
                <h1 class="text-3xl font-bold text-void-50">Settings</h1>
                <p class="text-void-400 mt-1">Server configuration and options</p>
            </header>

            <div class="grid gap-6 max-w-4xl">
                <!-- Server Settings -->
                <div class="glass rounded-xl p-6">
                    <h2 class="text-lg font-semibold text-void-50 mb-6 flex items-center gap-2">
                        <svg class="w-5 h-5 text-neon-green" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 12h14M5 12a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v4a2 2 0 01-2 2M5 12a2 2 0 00-2 2v4a2 2 0 002 2h14a2 2 0 002-2v-4a2 2 0 00-2-2m-2-4h.01M17 16h.01"/>
                        </svg>
                        Server Configuration
                    </h2>
                    <div class="grid grid-cols-2 gap-4">
                        <div class="bg-void-900/50 rounded-lg p-4">
                            <p class="text-void-500 text-xs uppercase tracking-wider mb-1">Public Host</p>
                            <p class="text-void-100 font-mono">{public_host}</p>
                        </div>
                        <div class="bg-void-900/50 rounded-lg p-4">
                            <p class="text-void-500 text-xs uppercase tracking-wider mb-1">Port / Protocol</p>
                            <p class="text-void-100 font-mono">{port}/{protocol}</p>
                        </div>
                        <div class="bg-void-900/50 rounded-lg p-4">
                            <p class="text-void-500 text-xs uppercase tracking-wider mb-1">VPN Subnet</p>
                            <p class="text-void-100 font-mono">{subnet}</p>
                        </div>
                        <div class="bg-void-900/50 rounded-lg p-4">
                            <p class="text-void-500 text-xs uppercase tracking-wider mb-1">Max Clients</p>
                            <p class="text-void-100 font-mono">{max_clients}</p>
                        </div>
                    </div>
                </div>

                <!-- Security Settings -->
                <div class="glass rounded-xl p-6">
                    <h2 class="text-lg font-semibold text-void-50 mb-6 flex items-center gap-2">
                        <svg class="w-5 h-5 text-neon-blue" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"/>
                        </svg>
                        Security & Authentication
                    </h2>
                    <div class="space-y-4">
                        <div class="flex items-center justify-between p-4 bg-void-900/50 rounded-lg">
                            <div>
                                <p class="font-medium text-void-100">OAuth2 / SSO</p>
                                <p class="text-sm text-void-500">Single Sign-On authentication</p>
                            </div>
                            {oauth_status}
                        </div>
                        <div class="flex items-center justify-between p-4 bg-void-900/50 rounded-lg">
                            <div>
                                <p class="font-medium text-void-100">TLS Auth</p>
                                <p class="text-sm text-void-500">Additional HMAC authentication</p>
                            </div>
                            {tls_auth_status}
                        </div>
                        <div class="flex items-center justify-between p-4 bg-void-900/50 rounded-lg">
                            <div>
                                <p class="font-medium text-void-100">Post-Quantum Key Exchange</p>
                                <p class="text-sm text-void-500">TLS 1.3, ML-KEM groups only, ephemeral keys</p>
                            </div>
                            <span class="text-neon-green">Always</span>
                        </div>
                    </div>
                </div>

                <!-- Danger Zone -->
                <div class="glass rounded-xl p-6 border border-neon-pink/20">
                    <h2 class="text-lg font-semibold text-neon-pink mb-6 flex items-center gap-2">
                        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"/>
                        </svg>
                        Danger Zone
                    </h2>
                    <div class="space-y-4">
                        <div class="p-4 bg-neon-pink/5 rounded-lg border border-neon-pink/10">
                            <p class="font-medium text-void-100">Regenerate CA</p>
                            <p class="text-sm text-void-500">Not done from the web UI: a new CA invalidates every client certificate, so it is made on the server with setup.</p>
                        </div>
                        <div class="p-4 bg-neon-pink/5 rounded-lg border border-neon-pink/10">
                            <p class="font-medium text-void-100">Disconnect All</p>
                            <p class="text-sm text-void-500">Not yet available: the web UI runs apart from the VPN server and cannot see or end its sessions. To cut a client off, revoke it on the Clients page.</p>
                        </div>
                    </div>
                </div>
            </div>
        </main>
    "##,
        nav = nav("settings"),
        public_host = html_escape(public_host),
        port = port,
        protocol = html_escape(&protocol.to_uppercase()),
        subnet = html_escape(subnet),
        max_clients = max_clients,
        oauth_status = oauth_status,
    );

    base("Settings", &content)
}

/// Client download success page with auto-download
/// (every copy of the config it makes, which holds the client's private
/// key, made at its final size and wiped once dropped, the page too; as
/// are the config generator's. Beyond reach: the copies made inside the
/// libraries that make the key, and the HTTP stack's buffers as it sends
/// the page)
pub fn client_download(
    client_name: &str,
    filename: &str,
    ovpn_content: &str,
) -> zeroize::Zeroizing<String> {
    use std::fmt::Write as _;
    use zeroize::Zeroizing;
    // Base64 encode the content for data URL download
    let encoded = Zeroizing::new(base64_encode(ovpn_content.as_bytes()));
    let preview = Zeroizing::new(html_escape(ovpn_content));
    let (nav, client_name, filename) = (
        nav("clients"),
        html_escape(client_name),
        html_escape(filename),
    );
    let mut content = Zeroizing::new(String::with_capacity(
        DOWNLOAD_ROOM
            + nav.len()
            + client_name.len()
            + filename.len()
            + encoded.len()
            + preview.len(),
    ));

    let _ = write!(
        content,
        r##"
        {nav}
        <main class="ml-64 p-8">
            <div class="max-w-xl mx-auto text-center py-12">
                <div class="w-20 h-20 mx-auto mb-6 rounded-full bg-neon-green/10 flex items-center justify-center glow-green">
                    <svg class="w-10 h-10 text-neon-green" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 13l4 4L19 7"/>
                    </svg>
                </div>
                <h1 class="text-2xl font-bold text-void-50 mb-2">Client Created Successfully</h1>
                <p class="text-void-400 mb-8">Configuration for <strong class="text-neon-green">{client_name}</strong> is ready</p>

                <div class="glass rounded-xl p-6 mb-8">
                    <p class="text-void-500 text-sm mb-4">Your download should start automatically. If not, click below:</p>
                    <a id="download-link" data-auto-download download="{filename}" href="data:application/x-openvpn-profile;base64,{encoded}" class="inline-flex items-center gap-2 px-6 py-3 bg-neon-green text-void-950 rounded-lg font-semibold hover:bg-neon-green/90 transition-colors glow-green">
                        <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4"/>
                        </svg>
                        Download {filename}
                    </a>
                </div>

                <div class="text-left glass rounded-xl p-6 mb-6">
                    <h2 class="font-semibold text-void-100 mb-4">Next Steps</h2>
                    <ol class="space-y-3 text-void-400 text-sm">
                        <li class="flex items-start gap-3">
                            <span class="shrink-0 w-6 h-6 rounded-full bg-neon-blue/10 text-neon-blue text-xs flex items-center justify-center font-bold">1</span>
                            <span>Transfer the .ovpn file to your device</span>
                        </li>
                        <li class="flex items-start gap-3">
                            <span class="shrink-0 w-6 h-6 rounded-full bg-neon-blue/10 text-neon-blue text-xs flex items-center justify-center font-bold">2</span>
                            <span>Import into your OpenVPN client (OpenVPN Connect, Tunnelblick, etc.)</span>
                        </li>
                        <li class="flex items-start gap-3">
                            <span class="shrink-0 w-6 h-6 rounded-full bg-neon-blue/10 text-neon-blue text-xs flex items-center justify-center font-bold">3</span>
                            <span>Connect and enjoy secure browsing!</span>
                        </li>
                    </ol>
                </div>

                <!-- Config Preview (collapsed by default) -->
                <details class="text-left glass rounded-xl p-6 mb-8">
                    <summary class="font-semibold text-void-100 cursor-pointer flex items-center gap-2">
                        <svg class="w-5 h-5 text-void-400" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M10 20l4-16m4 4l4 4-4 4M6 16l-4-4 4-4"/>
                        </svg>
                        View Configuration
                    </summary>
                    <pre class="mt-4 p-4 bg-void-900/50 rounded-lg text-xs text-void-300 font-mono overflow-x-auto max-h-64 overflow-y-auto">{ovpn_preview}</pre>
                </details>

                <a href="/admin/clients" class="inline-flex items-center gap-2 text-void-400 hover:text-void-100 transition-colors">
                    <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 19l-7-7 7-7"/>
                    </svg>
                    Back to Clients
                </a>
            </div>
        </main>
    "##,
        nav = nav,
        client_name = client_name,
        filename = filename,
        encoded = *encoded,
        ovpn_preview = *preview,
    );

    Zeroizing::new(base("Download Config", &content))
}

/// Room [`client_download`] leaves for its own text, around what it puts in
const DOWNLOAD_ROOM: usize = 8192;

/// Base64 encode bytes
fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    // (at its final size: no copy left by a reallocation)
    let mut result = String::with_capacity(data.len().div_ceil(3) * 4);

    for chunk in data.chunks(3) {
        let n = match chunk.len() {
            3 => ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32),
            2 => ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8),
            1 => (chunk[0] as u32) << 16,
            _ => continue,
        };

        result.push(ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        result.push(ALPHABET[((n >> 12) & 0x3F) as usize] as char);

        if chunk.len() > 1 {
            result.push(ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }

        if chunk.len() > 2 {
            result.push(ALPHABET[(n & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
    }

    result
}

/// HTML escape for displaying in pre tags
fn html_escape(s: &str) -> String {
    let escape = |c: char| match c {
        '&' => Some("&amp;"),
        '<' => Some("&lt;"),
        '>' => Some("&gt;"),
        '"' => Some("&quot;"),
        '\'' => Some("&#39;"),
        _ => None,
    };
    // (in one pass, at its final size: no partial copy left behind, e.g.
    // of a config holding a private key)
    let len = s
        .chars()
        .map(|c| escape(c).map_or(c.len_utf8(), str::len))
        .sum();
    let mut escaped = String::with_capacity(len);
    for c in s.chars() {
        match escape(c) {
            Some(entity) => escaped.push_str(entity),
            None => escaped.push(c),
        }
    }
    escaped
}

/// Quick generate page - simple form for fast config generation
pub fn quick_generate(
    csrf_token: &str,
    notice: Option<&Notice>,
    name: &str,
    mobile: bool,
) -> String {
    // Escaped once for every form below (format! captures it by name)
    let csrf_token = &html_escape(csrf_token);
    let content = format!(
        r##"
        {nav}
        <main class="ml-64 p-8">
            <header class="mb-8">
                <a href="/admin/clients" class="inline-flex items-center gap-2 text-void-400 hover:text-void-100 transition-colors mb-4">
                    <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M15 19l-7-7 7-7"/>
                    </svg>
                    Back to Clients
                </a>
                <h1 class="text-3xl font-bold text-void-50">Quick Generate .ovpn</h1>
                <p class="text-void-400 mt-1">Generate and download a VPN configuration instantly: its certificate lasts the configured lifetime and holds no email (Add Client chooses both)</p>
            </header>
            {notice}

            <div class="max-w-xl">
                <div class="glass rounded-xl p-8">
                    <form action="/admin/clients/quick-generate" method="POST" class="space-y-6">
                        <input type="hidden" name="csrf_token" value="{csrf_token}">
                        <div>
                            <label for="name" class="block text-sm font-medium text-void-300 mb-2">Client Name</label>
                            <input type="text" id="name" name="name" required value="{name}"
                                class="w-full px-4 py-3 bg-void-900/50 border border-void-700/50 rounded-lg text-void-100 placeholder-void-500 focus:outline-hidden focus:border-neon-green focus:ring-1 focus:ring-neon-green transition-colors"
                                placeholder="e.g., johns-laptop, mobile-phone">
                            <p class="text-xs text-void-500 mt-1">Used in the certificate and filename</p>
                        </div>

                        <div class="flex items-center gap-3 p-4 bg-void-900/50 rounded-lg">
                            <input type="checkbox" id="mobile" name="mobile" value="true"{mobile_checked}
                                class="w-4 h-4 text-neon-green bg-void-900 border-void-600 rounded focus:ring-neon-green focus:ring-2">
                            <label for="mobile" class="text-void-300">
                                <span class="font-medium">Mobile optimized</span>
                                <span class="block text-xs text-void-500">Includes settings for mobile networks (reconnection, retry)</span>
                            </label>
                        </div>

                        <button type="submit" class="w-full flex items-center justify-center gap-2 px-6 py-3 bg-neon-green text-void-950 rounded-lg font-semibold hover:bg-neon-green/90 transition-colors glow-green">
                            <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4"/>
                            </svg>
                            Generate & Download .ovpn
                        </button>
                    </form>
                </div>

                <div class="mt-8 glass rounded-xl p-6">
                    <h3 class="font-semibold text-void-100 mb-4 flex items-center gap-2">
                        <svg class="w-5 h-5 text-neon-blue" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/>
                        </svg>
                        About Quick Generate
                    </h3>
                    <ul class="space-y-2 text-void-400 text-sm">
                        <li class="flex items-start gap-2">
                            <span class="text-neon-green">✓</span>
                            Generates a fresh certificate and private key
                        </li>
                        <li class="flex items-start gap-2">
                            <span class="text-neon-yellow">!</span>
                            The same name sent again from this page within ten minutes downloads the same file (with Mobile optimized changed, nothing), never a second certificate (later, it is refused): give each device its own name
                        </li>
                        <li class="flex items-start gap-2">
                            <span class="text-neon-green">✓</span>
                            Downloads immediately (the web UI keeps no record of issued clients)
                        </li>
                        <li class="flex items-start gap-2">
                            <span class="text-neon-green">✓</span>
                            Configuration is ready to import into OpenVPN clients
                        </li>
                        <li class="flex items-start gap-2">
                            <span class="text-neon-yellow">⚠</span>
                            Revoke one by its exact name on the Clients page, as one from Add Client
                        </li>
                    </ul>
                </div>
            </div>
        </main>
    "##,
        nav = nav("clients"),
        notice = notice.map(Notice::html).unwrap_or_default(),
        name = html_escape(name),
        mobile_checked = if mobile { " checked" } else { "" },
    );

    base("Quick Generate", &content)
}

/// Error page
pub fn error_page(status: u16, message: &str) -> String {
    error_page_to(status, message, ("/admin", "Back to Dashboard"))
}

/// [`error_page`], its link `back` (where, and its label): e.g. the form
/// its message says to open again
pub fn error_page_to(status: u16, message: &str, back: (&str, &str)) -> String {
    error_page_titled(status, None, message, back)
}

/// [`error_page_to`], headed `title` where given, else as its status says
pub fn error_page_titled(
    status: u16,
    title: Option<&str>,
    message: &str,
    back: (&str, &str),
) -> String {
    let (status_title, emoji) = match status {
        404 => ("Not Found", "🔍"),
        403 => ("Forbidden", "🚫"),
        409 => ("Not Issued Again", "🔁"),
        500 => ("Server Error", "💥"),
        503 => ("Not Available Now", "⏳"),
        _ => ("Error", "⚠️"),
    };
    let title = title.unwrap_or(status_title);

    let content = format!(
        r##"
        <div class="min-h-screen flex items-center justify-center p-8">
            <div class="text-center">
                <div class="text-6xl mb-6">{emoji}</div>
                <h1 class="text-6xl font-bold text-neon-pink text-glow mb-4">{status}</h1>
                <h2 class="text-2xl font-semibold text-void-100 mb-2">{title}</h2>
                <p class="text-void-400 mb-8 max-w-md">{message}</p>
                <a href="{back_href}" class="inline-flex items-center gap-2 px-6 py-3 bg-neon-green text-void-950 rounded-lg font-semibold hover:bg-neon-green/90 transition-colors glow-green">
                    <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 12l2-2m0 0l7-7 7 7M5 10v10a1 1 0 001 1h3m10-11l2 2m-2-2v10a1 1 0 01-1 1h-3m-6 0a1 1 0 001-1v-4a1 1 0 011-1h2a1 1 0 011 1v4a1 1 0 001 1m-6 0h6"/>
                    </svg>
                    {back_label}
                </a>
            </div>
        </div>
    "##,
        emoji = emoji,
        status = status,
        title = html_escape(title),
        message = html_escape(message),
        back_href = html_escape(back.0),
        back_label = html_escape(back.1),
    );

    base(title, &content)
}

// ============================================================================
// Helper types and functions
// ============================================================================

/// Session info for templates
pub struct SessionInfo {
    pub client_name: String,
    pub vpn_ip: String,
    pub real_ip: String,
    pub connected_at: String,
    pub data_usage: String,
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_refilled_form_keeps_its_expiry() {
        let options = super::expiry_options(365, 7);
        assert!(
            options.contains(r#"<option value="7" selected>"#),
            "{options}"
        );
        assert_eq!(options.matches("selected").count(), 1, "{options}");
        let page = super::quick_generate("t", None, "alice", true);
        assert!(page.contains(r#"value="alice""#) && page.contains(" checked"));
    }

    #[test]
    fn the_form_offers_no_expiry_past_the_configured_lifetime() {
        let options = super::expiry_options(90, 0);
        assert!(
            options.starts_with(r#"<option value="90">3 Months"#),
            "{options}"
        );
        assert!(
            !options.contains("365") && !options.contains("180"),
            "{options}"
        );
        assert!(super::expiry_options(1, 0).contains(">1 Day (the most)<"));
        let unchosen = super::expiry_options(365, super::EXPIRY_UNCHOSEN);
        assert!(unchosen.starts_with(r#"<option value="" selected disabled>"#));
        assert_eq!(unchosen.matches(" selected").count(), 1);
        let kept = super::expiry_options(365, 13);
        // (in its place among the others, longest first)
        assert!(
            kept.contains(r#"<option value="30">30 Days</option><option value="13" selected>13 Days</option><option value="7">"#),
            "{kept}"
        );
        assert_eq!(kept.matches(" selected").count(), 1);
        let options = super::expiry_options(60, 0);
        assert!(options.starts_with(r#"<option value="60">"#), "{options}");
        assert!(options.contains(r#"value="30""#) && !options.contains(r#"value="90""#));
    }

    use super::*;

    #[test]
    fn csrf_tokens_are_escaped_in_every_form() {
        let token = "a\"b<c";
        let pages = [
            clients_list(token, None),
            new_client(token, 365, None, "", "", 0),
            quick_generate(token, None, "", false),
        ];
        for page in &pages {
            assert!(!page.contains(token), "unescaped token in a form");
            assert!(page.contains("csrf_token"));
        }
    }

    #[test]
    fn the_assets_version_is_their_bytes_digest() {
        // (the same from any build of the same bytes, whatever its compiler)
        use sha2::Digest;
        let digest = sha2::Sha256::new()
            .chain_update(super::APP_CSS)
            .chain_update([0])
            .chain_update(super::APP_JS)
            .finalize();
        let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(super::asset_version(), hex);
    }

    #[test]
    fn expiry_choices_run_longest_first() {
        let options = super::expiry_options(400, 45);
        let days: Vec<u32> = options
            .split(r#"value=""#)
            .skip(1)
            .filter_map(|o| o.split('"').next()?.parse().ok())
            .collect();
        assert_eq!(days, [400, 365, 180, 90, 45, 30, 7]);
        assert!(options.contains(r#"value="45" selected"#));
    }

    #[test]
    fn the_sidebar_shows_this_builds_version() {
        assert!(super::nav("dashboard").contains(&format!("v{}<", env!("CARGO_PKG_VERSION"))));
    }

    #[test]
    fn quick_generate_says_a_name_sent_again_gives_the_same_file() {
        let page = super::quick_generate("t", None, "", false);
        assert!(page.contains("downloads the same file"));
        assert!(page.contains("give each device its own name"));
    }

    #[test]
    fn an_error_page_names_its_status_and_links_back() {
        let page = super::error_page_to(409, "spent", ("/admin/clients/new", "Back to New Client"));
        assert!(page.contains("Not Issued Again"));
        assert!(page.contains(r#"href="/admin/clients/new""#));
        assert!(page.contains("Back to New Client"));
        assert!(super::error_page(503, "x").contains("Not Available Now"));
        let revoked = super::error_page_titled(409, Some("Revoked While Issued"), "x", ("/", "b"));
        assert!(revoked.contains("Revoked While Issued"));
        assert!(!revoked.contains("Not Issued Again"));
        assert!(super::error_page(404, "x").contains(r#"href="/admin""#));
    }

    #[test]
    fn no_page_claims_the_server_is_up() {
        // (the web UI cannot see the VPN server: no badge says it is online)
        let page = super::base("t", "");
        assert!(!page.contains("Online"));
        assert!(!super::dashboard("1m", "h", 1194, "udp", "10.8.0.0/24").contains("Online"));
    }

    #[test]
    fn the_pages_own_classes_yield_to_utilities() {
        // (in the components layer, below the utilities: a utility on the
        // same element, e.g. a panel's border colour, wins)
        let css = super::APP_CSS;
        let components = css.find("@layer components{").expect("components layer");
        let utilities = css.find("@layer utilities{").expect("utilities layer");
        assert!(components < utilities);
        for class in [
            ".glass{",
            ".glow-green{",
            ".text-glow{",
            ".grid-bg{",
            ".stat-card{",
        ] {
            let at = css.find(class).unwrap_or_else(|| panic!("{class} missing"));
            assert!(
                components < at && at < utilities,
                "{class} outside the components layer"
            );
        }
        // (the page dark under its grid, never the browser's white canvas)
        assert!(css.contains("background-color:#0d0e10"));
    }

    #[test]
    fn settings_say_whether_tls_auth_is_on() {
        let page =
            |tls_auth| super::settings("h", 1194, "udp", "10.8.0.0/24", 10, false, None, tls_auth);
        let tls_auth = |page: &str| {
            let at = page.find("TLS Auth").unwrap();
            let rest = &page[at..];
            let end = rest.find("</span>").unwrap();
            rest[..end].to_string()
        };
        assert!(tls_auth(&page(true)).ends_with("Enabled"));
        assert!(tls_auth(&page(false)).ends_with("Disabled"));
        assert!(!page(true).contains("ECDHE"));
    }

    #[test]
    fn config_values_are_escaped_on_every_page() {
        let host = "vpn<b>x</b>";
        for page in [
            super::dashboard("1m", host, 1194, "udp<i>", "10.8.0.0/24<u>"),
            super::settings(
                host,
                1194,
                "udp<i>",
                "10.8.0.0/24<u>",
                10,
                true,
                Some("<s>idp</s>"),
                true,
            ),
        ] {
            for raw in ["<b>x</b>", "<I>", "<u>", "<s>idp</s>"] {
                assert!(!page.contains(raw), "{raw} unescaped");
            }
            assert!(page.contains("vpn&lt;b&gt;"));
        }
    }

    #[test]
    fn only_an_outcome_is_read_out() {
        assert!(
            super::Notice::Success("done")
                .html()
                .contains(r#"role="status""#)
        );
        assert!(
            super::Notice::Error("failed")
                .html()
                .contains(r#"role="status""#)
        );
        assert!(!super::Notice::Info("standing").html().contains("role="));
    }

    #[test]
    fn a_key_page_is_made_at_its_final_size() {
        let escaped = super::html_escape("<a href='x'>&\"é</a>");
        assert_eq!(escaped, "&lt;a href=&#39;x&#39;&gt;&amp;&quot;é&lt;/a&gt;");
        assert_eq!(escaped.capacity(), escaped.len());
        for n in [0, 1, 2, 3, 4, 100] {
            let encoded = super::base64_encode(&vec![7; n]);
            assert_eq!(encoded.capacity(), encoded.len(), "{n}");
        }
        let content = "k".repeat(10_000);
        let page = super::base("t", &content);
        assert_eq!(page.capacity(), 1 + content.len() + super::BASE_ROOM);
        let config = "-----BEGIN PRIVATE KEY-----\n".to_string() + &"A".repeat(5000);
        let page = super::client_download("alice", "alice.ovpn", &config);
        assert!(page.contains("BEGIN PRIVATE KEY"));
    }
}

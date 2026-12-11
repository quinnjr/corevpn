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

/// The failed sign-ins of one client within [`FAILURE_WINDOW`] past which
/// its sign-ins are paced: each is checked unpaced while it has no more
/// than this (so the one that makes it more is too), the next paced. Per
/// web UI process: N replicas let N times as many through
const FREE_FAILURES: usize = 10;

/// How long a failed sign-in counts towards [`FREE_FAILURES`]
const FAILURE_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);

/// The time each check of a paced client's password takes its turn for:
/// at most four checks a second from it, however many connections
const CHECK_PACE: std::time::Duration = std::time::Duration::from_millis(250);

/// The most of one client's requests waiting their turn while paced: more
/// are told to retry (429), never checked, never held open
const MOST_WAITING: usize = 64;

/// The most clients whose failures are kept: past it, those with no recent
/// failure and none held by a request are forgotten, then, down to three
/// quarters of it, those whose last failure is oldest (see [`Pacer::client`]).
/// A new client, e.g. the admin's, always gets a count of its own: with every
/// entry held by a request in flight, or paced now (never forgotten below
/// [`HARD_MOST_CLIENTS`]), the table grows past it, by those requests' clients
/// and the new clients of the [`RESCAN_EVERY`] after a scan that could forget
/// none
const MOST_CLIENTS: usize = 4096;

/// The most clients kept in any case: past it, even those paced now are
/// forgotten, the oldest last failure first, down to three quarters of it
/// (an attacker's count then flushed, but only one with this many
/// addresses failing at once)
const HARD_MOST_CLIENTS: usize = MOST_CLIENTS * 4;

/// How often a table past [`MOST_CLIENTS`] is scanned for clients to
/// forget, when the last scan could forget none (all held)
const RESCAN_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// Online guessing at the admin password, slowed, for each client (by its
/// address, see [`client_address`]; an IPv6 one by its /64, so one with a whole
/// routed prefix gets a count for each /64 in it) on its own: past
/// [`FREE_FAILURES`] failed sign-ins from it in [`FAILURE_WINDOW`], every
/// request of its with credentials, right or wrong, waits its turn before they
/// are checked (one at a time, [`CHECK_PACE`] each), so its timing never tells
/// a guess right before it is answered. Another client, e.g. the admin's, is
/// never slowed by it.
///
/// Clients no address tells apart (e.g. all behind a proxy not set as
/// trusted, `--trusted-proxy`) share one count, so a browser already
/// signed in skips the turn: by its session cookie, one this process
/// issued once its credentials were right (see [`sign_in_plan`]), never
/// one a request merely brought, even a `__Host-` one (another service on
/// the same host, on another port, can set that), so no one without the
/// password can make one known.
struct Pacer {
    clients: std::sync::Mutex<Option<std::collections::HashMap<Key, std::sync::Arc<Client>>>>,
    /// Sessions issued to signed-in browsers, and when
    signed_in: std::sync::Mutex<Option<std::collections::HashMap<String, tokio::time::Instant>>>,
    /// Sessions issued on a right sign-in, not yet sent back: known only
    /// once they are, so a script signing in with no cookie jar never
    /// fills [`Pacer::signed_in`]
    offered: std::sync::Mutex<Option<std::collections::HashMap<String, Offer>>>,
    /// Requests let past the turn by a known session and not yet checked,
    /// by session (see [`Pacer::past_the_turn`])
    unturned: std::sync::Mutex<Option<std::collections::HashMap<String, usize>>>,
    /// When the client table was last scanned for clients to forget, none
    /// made room for, and how many it then held
    scanned: std::sync::Mutex<Option<(tokio::time::Instant, usize)>>,
}

/// Whose sign-ins a count is of: a client (none: one no address tells
/// apart), and whether they came from another site (`Sec-Fetch-Site`),
/// counted apart, so a page that sends the admin's browser to the web UI
/// with wrong credentials never paces the admin's own sign-ins (nor, as a
/// client can say it of its own, does saying so let any go unpaced)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Key {
    client: Option<std::net::IpAddr>,
    foreign: bool,
}

impl From<Option<std::net::IpAddr>> for Key {
    fn from(client: Option<std::net::IpAddr>) -> Self {
        Self {
            client,
            foreign: false,
        }
    }
}

/// When a session was offered (see [`Pacer::offer`]), and to which client
type Offer = (tokio::time::Instant, Option<std::net::IpAddr>);

/// The most requests of one known session let past the turn at once, not
/// yet checked: more than a browser opens, so a leaked session id buys no
/// more unpaced guesses than this before the first fails and forgets it
const MOST_UNTURNED: usize = 8;

/// A known session's place among its requests let past the turn (see
/// [`Pacer::past_the_turn`]), given up when it is dropped
struct Unturned<'a>(&'a Pacer, String);

impl Drop for Unturned<'_> {
    fn drop(&mut self) {
        let mut unturned = self
            .0
            .unturned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(unturned) = unturned.as_mut() {
            if let Some(count) = unturned.get_mut(&self.1) {
                *count -= 1;
                if *count == 0 {
                    unturned.remove(&self.1);
                }
            }
        }
    }
}

/// The most sessions offered to one client and not yet sent back: its
/// oldest forgotten past it, so a client signing in without a cookie jar
/// never pushes another's out
const MOST_OFFERED_EACH: usize = 16;

/// One client's failed sign-ins and turn (see [`Pacer`])
#[derive(Default)]
struct Client {
    failures: std::sync::Mutex<std::collections::VecDeque<tokio::time::Instant>>,
    turn: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>>,
    waiting: std::sync::atomic::AtomicUsize,
    warned: std::sync::atomic::AtomicBool,
    /// Its sign-ins let through unpaced and not yet checked: each counts
    /// as a failure until its own is known, so many at once never pass
    /// [`FREE_FAILURES`] together. Right ones too, as any could be wrong:
    /// more than that many at once from a client not yet known (e.g. a
    /// script signing in in parallel) wait their turn, by design
    unchecked: std::sync::atomic::AtomicUsize,
}

/// A sign-in's turn (see [`Pacer::take_turn`]): held until its credentials
/// are checked and, if wrong, counted
struct Turn {
    _unchecked: Option<Unchecked>,
    /// A paced one's: its place among the waiting and its turn, both kept
    /// until it is checked
    _waiting: Option<Waiting>,
    _turn: Option<tokio::sync::OwnedSemaphorePermit>,
}

/// An unpaced sign-in's place among its client's [`Client::unchecked`],
/// given up once it is dropped
struct Unchecked(std::sync::Arc<Client>);

impl Drop for Unchecked {
    fn drop(&mut self) {
        self.0
            .unchecked
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Client {
    /// Its failures within the window, older ones forgotten
    fn recent_failures(&self) -> usize {
        let mut failures = self
            .failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while failures
            .front()
            .is_some_and(|at| at.elapsed() >= FAILURE_WINDOW)
        {
            failures.pop_front();
        }
        failures.len()
    }
}

/// How long a signed-in browser's session skips the turn
const SIGNED_IN_FOR: std::time::Duration = std::time::Duration::from_secs(12 * 60 * 60);

/// The most signed-in sessions kept (the oldest forgotten first)
const MOST_SIGNED_IN: usize = 1024;

/// A request's place among its client's waiting, given up when it is
/// dropped (e.g. its connection closed)
struct Waiting(std::sync::Arc<Client>);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0
            .waiting
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Pacer {
    const fn new() -> Self {
        Self {
            clients: std::sync::Mutex::new(None),
            scanned: std::sync::Mutex::new(None),
            signed_in: std::sync::Mutex::new(None),
            offered: std::sync::Mutex::new(None),
            unturned: std::sync::Mutex::new(None),
        }
    }

    /// The count of client `client` (none: one no address tells apart);
    /// a new one always its own, the table made room for at once by a
    /// quarter, so a flood from many addresses scans it only once in a
    /// thousand new clients; never one a request still holds (checked,
    /// waiting, or in its turn) forgotten, the table then let grow
    fn client(&self, client: impl Into<Key>) -> std::sync::Arc<Client> {
        let client = client.into();
        let mut clients = self
            .clients
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let clients = clients.get_or_insert_with(Default::default);
        if let Some(known) = clients.get(&client) {
            return known.clone();
        }
        // (full: scanned, but, while every entry is held, at most once a
        // second, never on each new client)
        let scan = clients.len() >= MOST_CLIENTS && {
            let scanned = self
                .scanned
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // (past the hard bound: at once, its paced clients then
            // forgotten too; but after a scan there that freed nothing,
            // every entry held, only once grown by another MOST_CLIENTS,
            // never a whole-table scan for each new client)
            scanned.is_none_or(|(at, then)| {
                at.elapsed() >= RESCAN_EVERY
                    || (clients.len() >= HARD_MOST_CLIENTS
                        && (then < HARD_MOST_CLIENTS || clients.len() >= then + MOST_CLIENTS))
            })
        };
        if scan {
            // (held by a request beside the table: never forgotten, its
            // count then lost under it)
            let held = |c: &std::sync::Arc<Client>| std::sync::Arc::strong_count(c) > 1;
            clients.retain(|_, c| c.recent_failures() > 0 || held(c));
            // (still over three quarters, e.g. a flood from many addresses:
            // those whose last failure is oldest forgotten, none held, none
            // paced now (its count never flushed by a flood from other
            // addresses) until past the hard bound)
            let forget_oldest =
                |clients: &mut std::collections::HashMap<Key, std::sync::Arc<Client>>,
                 room: usize,
                 paced_too: bool| {
                    if clients.len() <= room {
                        return;
                    }
                    let mut oldest: Vec<(Option<tokio::time::Instant>, Key)> = clients
                        .iter()
                        .filter(|(_, c)| {
                            !held(c) && (paced_too || c.recent_failures() <= FREE_FAILURES)
                        })
                        .map(|(key, c)| {
                            let last = c
                                .failures
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .back()
                                .copied();
                            (last, *key)
                        })
                        .collect();
                    oldest.sort_unstable_by_key(|(last, _)| *last);
                    let excess = clients.len() - room;
                    for (_, key) in oldest.into_iter().take(excess) {
                        clients.remove(&key);
                    }
                };
            forget_oldest(clients, MOST_CLIENTS * 3 / 4, false);
            if clients.len() >= HARD_MOST_CLIENTS {
                forget_oldest(clients, HARD_MOST_CLIENTS * 3 / 4, true);
            }
            // (no room made, every entry held: not scanned again for a
            // second; room made: scanned again as soon as it is full)
            *self
                .scanned
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = (clients.len()
                >= MOST_CLIENTS)
                .then(|| (tokio::time::Instant::now(), clients.len()));
        }
        clients.entry(client).or_default().clone()
    }

    /// A place past the turn for a request of known `session`, held until
    /// it is checked; none if [`MOST_UNTURNED`] of its already are (it
    /// then waits its turn as any)
    fn past_the_turn(&self, session: String) -> Option<Unturned<'_>> {
        let mut unturned = self
            .unturned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = unturned
            .get_or_insert_with(Default::default)
            .entry(session.clone())
            .or_default();
        if *count >= MOST_UNTURNED {
            return None;
        }
        *count += 1;
        Some(Unturned(self, session))
    }

    /// Forgets `sessions` as signed in, e.g. one that then failed its
    /// credentials: a leaked session id buys no more unpaced guesses than
    /// [`MOST_UNTURNED`], those let past the turn at once as the first
    /// fails
    fn forget(&self, sessions: &[String]) {
        // (offers first, as [`Pacer::sent_back`] locks them: one offered,
        // never made known after)
        let mut offered = self
            .offered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut signed_in = self
            .signed_in
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for session in sessions {
            if let Some(offered) = offered.as_mut() {
                offered.remove(session);
            }
            if let Some(signed_in) = signed_in.as_mut() {
                signed_in.remove(session);
            }
        }
    }

    /// Notes `session` as issued to a browser that signed in
    fn sign_in(&self, session: String) {
        Self::note_in(&self.signed_in, session);
    }

    /// Notes `session` as issued on a right sign-in, to be known once its
    /// browser sends it back (see [`Pacer::sent_back`])
    fn offer(&self, session: String, client: Option<std::net::IpAddr>) {
        let mut offered = self
            .offered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let offered = offered.get_or_insert_with(Default::default);
        offered.retain(|_, (at, _)| at.elapsed() < SIGNED_IN_FOR);
        let oldest_of = |offered: &std::collections::HashMap<String, Offer>,
                         only: Option<Option<std::net::IpAddr>>| {
            offered
                .iter()
                .filter(|(_, (_, of))| only.is_none_or(|only| *of == only))
                .min_by_key(|(_, (at, _))| *at)
                .map(|(id, _)| id.clone())
        };
        // (its own oldest first: no client pushes another's out)
        if offered.values().filter(|(_, of)| *of == client).count() >= MOST_OFFERED_EACH {
            if let Some(oldest) = oldest_of(offered, Some(client)) {
                offered.remove(&oldest);
            }
        }
        while offered.len() >= MOST_SIGNED_IN {
            let Some(oldest) = oldest_of(offered, None) else {
                break;
            };
            offered.remove(&oldest);
        }
        offered.insert(session, (tokio::time::Instant::now(), client));
    }

    /// Whether `session` was offered (see [`Pacer::offer`]): then known
    /// from now on
    fn sent_back(&self, session: &str) -> bool {
        // (made known with the offers still locked: a `forget` of it at
        // once lands wholly before or after, never between, so never undone)
        let mut offered = self
            .offered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let was = offered
            .as_mut()
            .and_then(|offered| offered.remove(session))
            .is_some_and(|(at, _)| at.elapsed() < SIGNED_IN_FOR);
        if was {
            self.sign_in(session.to_string());
        }
        drop(offered);
        was
    }

    /// Keeps `session` fresh if it is known still, in one look: never one
    /// forgotten meanwhile (e.g. by a wrong guess with it) made known again
    fn refresh(&self, session: &str) -> bool {
        let mut signed_in = self
            .signed_in
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match signed_in
            .as_mut()
            .and_then(|signed_in| signed_in.get_mut(session))
        {
            Some(at) if at.elapsed() < SIGNED_IN_FOR => {
                *at = tokio::time::Instant::now();
                true
            }
            _ => false,
        }
    }

    /// Notes `session` in `table`, now, the oldest forgotten past
    /// [`MOST_SIGNED_IN`]
    fn note_in(
        table: &std::sync::Mutex<Option<std::collections::HashMap<String, tokio::time::Instant>>>,
        session: String,
    ) {
        let mut signed_in = table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let signed_in = signed_in.get_or_insert_with(Default::default);
        signed_in.retain(|_, at| at.elapsed() < SIGNED_IN_FOR);
        // (one known already: kept fresh, never another forgotten for it)
        if let Some(at) = signed_in.get_mut(&session) {
            *at = tokio::time::Instant::now();
            return;
        }
        while signed_in.len() >= MOST_SIGNED_IN {
            let Some(oldest) = signed_in
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(id, _)| id.clone())
            else {
                break;
            };
            signed_in.remove(&oldest);
        }
        signed_in.insert(session, tokio::time::Instant::now());
    }

    /// The first of `sessions` issued to a browser that signed in
    fn known_of(&self, sessions: &[String]) -> Option<String> {
        sessions
            .iter()
            .find(|id| self.signed_in(std::slice::from_ref(id)))
            .cloned()
    }

    /// Whether any of `sessions` was issued to a browser that signed in
    fn signed_in(&self, sessions: &[String]) -> bool {
        let signed_in = self
            .signed_in
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        signed_in.as_ref().is_some_and(|signed_in| {
            sessions.iter().any(|id| {
                signed_in
                    .get(id)
                    .is_some_and(|at| at.elapsed() < SIGNED_IN_FOR)
            })
        })
    }

    /// The failures of `client` within the window
    #[cfg(test)]
    fn recent_failures(&self, client: impl Into<Key>) -> usize {
        self.client(client).recent_failures()
    }

    /// Whether `client`'s sign-ins are paced now
    #[cfg(test)]
    fn pacing(&self, client: impl Into<Key>) -> bool {
        self.recent_failures(client) > FREE_FAILURES
    }

    /// Counts a failed sign-in of `client`
    fn failed(&self, client: impl Into<Key>) {
        let client = self.client(client);
        let mut failures = client
            .failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        failures.push_back(tokio::time::Instant::now());
        // (never more kept than pacing needs)
        while failures.len() > FREE_FAILURES * 4 {
            failures.pop_front();
        }
    }

    /// Waits this request's turn among `client`'s, if its sign-ins are
    /// paced: none if too many of its already wait (the request is then
    /// told to retry, unchecked). Held until the request's credentials are
    /// checked and counted.
    async fn take_turn(&self, client: impl Into<Key>) -> Option<Turn> {
        let key = client.into();
        let count = self.client(key);
        // (its place among the unpaced taken before the count is read, so
        // sign-ins at once each see the others: never more than the free
        // failures let through together)
        let ahead = count
            .unchecked
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let unchecked = Unchecked(count.clone());
        if count.recent_failures() + ahead <= FREE_FAILURES {
            count
                .warned
                .store(false, std::sync::atomic::Ordering::Relaxed);
            return Some(Turn {
                _unchecked: Some(unchecked),
                _waiting: None,
                _turn: None,
            });
        }
        drop(unchecked);
        // (logged only for failures: never for right sign-ins held back,
        // as many at once, e.g. several admins behind one address)
        if count.recent_failures() > FREE_FAILURES
            && !count
                .warned
                .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            let from: String = key.client.map_or_else(
                || "clients no address tells apart (set --trusted-proxy behind a proxy)".into(),
                client_label,
            );
            let from = if key.foreign {
                format!("{from}, sent by other sites' pages")
            } else {
                from
            };
            tracing::warn!(
                "Over {FREE_FAILURES} failed web UI sign-ins in the last minute from {from}: \
                 its sign-ins are checked in turn, at most four a second, until they stop"
            );
        }
        if count
            .waiting
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            >= MOST_WAITING
        {
            count
                .waiting
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            return None;
        }
        let waiting = Waiting(count.clone());
        let turn = count
            .turn
            .get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(1)))
            .clone();
        let Ok(turn) = turn.acquire_owned().await else {
            return None;
        };
        tokio::time::sleep(CHECK_PACE).await;
        Some(Turn {
            _unchecked: None,
            _waiting: Some(waiting),
            _turn: Some(turn),
        })
    }
}

/// The proxies trusted to say a request's client (`--trusted-proxy`), set
/// once as the web UI starts
static TRUSTED_PROXIES: std::sync::OnceLock<Vec<ipnet::IpNet>> = std::sync::OnceLock::new();

/// Sets the proxies trusted to name a request's client in
/// `X-Forwarded-For` (see [`client_address`])
pub fn set_trusted_proxies(proxies: Vec<ipnet::IpNet>) {
    let _ = TRUSTED_PROXIES.set(proxies);
}

/// An IPv4 address as such, also as a dual-stack listener gives it,
/// `::ffff:a.b.c.d`, so an IPv4 network trusts it
fn canonical(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, std::net::IpAddr::V4),
        v4 => v4,
    }
}

/// Whether `ip` (made [`canonical`]) is in a network of `trusted`: an
/// IPv4 one also as IPv4-mapped IPv6, so a network written as such, e.g.
/// `::ffff:0:0/96` or wider, trusts it too
fn trusts(trusted: &[ipnet::IpNet], ip: &std::net::IpAddr) -> bool {
    let mapped = match ip {
        std::net::IpAddr::V4(v4) => Some(std::net::IpAddr::V6(v4.to_ipv6_mapped())),
        std::net::IpAddr::V6(_) => None,
    };
    trusted
        .iter()
        .any(|net| net.contains(ip) || mapped.is_some_and(|m| net.contains(&m)))
}

/// Whether a request from `peer` is believed when it says how it was
/// reached (`X-Forwarded-Proto`, see [`super::csrf`]): from anyone while
/// no proxy is set as trusted (`--trusted-proxy`), as before; once one is,
/// only from those
pub fn proxy_headers_believed(peer: Option<std::net::IpAddr>) -> bool {
    believed_from(peer, TRUSTED_PROXIES.get().map_or(&[], Vec::as_slice))
}

/// See [`proxy_headers_believed`]
fn believed_from(peer: Option<std::net::IpAddr>, trusted: &[ipnet::IpNet]) -> bool {
    trusted.is_empty() || peer.is_some_and(|peer| trusts(trusted, &canonical(peer)))
}

/// The address a request's sign-ins are counted under (see [`Pacer`]): its
/// connection's `peer`, or, from a proxy in `trusted`, the nearest address
/// in its `X-Forwarded-For` not itself trusted (each trusted proxy appends
/// the address it was reached from; one a client wrote itself sits further
/// left, never read past an untrusted one); an IPv6 one by its /64, as one
/// host commonly holds a whole /64; none without a peer
fn client_address(
    peer: Option<std::net::IpAddr>,
    headers: &axum::http::HeaderMap,
    trusted: &[ipnet::IpNet],
) -> Option<std::net::IpAddr> {
    let is_trusted = |ip: &std::net::IpAddr| trusts(trusted, ip);
    // (an X-Forwarded-For entry: an address, bracketed or not, with or
    // without a port, as proxies write them)
    let hop_address = |hop: &str| {
        // (a zone, e.g. `fe80::1%eth0`, dropped)
        let unzoned;
        let hop = match hop.find('%') {
            Some(at) => {
                let end = hop[at..].find(']').map_or(hop.len(), |end| at + end);
                unzoned = format!("{}{}", &hop[..at], &hop[end..]);
                unzoned.as_str()
            }
            None => hop,
        };
        hop.parse::<std::net::IpAddr>()
            .ok()
            .or_else(|| hop.parse::<std::net::SocketAddr>().ok().map(|s| s.ip()))
            .or_else(|| {
                hop.strip_prefix('[')
                    .and_then(|h| h.strip_suffix(']'))
                    .and_then(|h| h.parse().ok())
            })
            .map(canonical)
    };
    let mut client = canonical(peer?);
    if is_trusted(&client) {
        // (each entry on its own, from the header's bytes: one a client
        // wrote that is not text never hides the address a proxy added)
        let forwarded: Vec<Option<&str>> = headers
            .get_all("x-forwarded-for")
            .iter()
            .flat_map(|v| v.as_bytes().split(|b| *b == b','))
            .map(|hop| std::str::from_utf8(hop).ok().map(str::trim))
            .collect();
        for hop in forwarded.iter().rev() {
            // (an empty entry, as some proxies write: passed over)
            if *hop == Some("") {
                continue;
            }
            let Some(ip) = hop.and_then(hop_address) else {
                // (not an address, e.g. "unknown": the chain is not read
                // past it)
                break;
            };
            client = ip;
            if !is_trusted(&ip) {
                break;
            }
        }
    }
    Some(match client {
        std::net::IpAddr::V6(v6) => {
            let bits = u128::from(v6) & !((1u128 << 64) - 1);
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(bits))
        }
        v4 => v4,
    })
}

/// See [`Pacer`]
static PACER: Pacer = Pacer::new();

/// HTTP Basic Authentication middleware
///
/// Requires the `COREVPN_ADMIN_PASSWORD` environment variable to be set.
/// Username is always "admin". Failed sign-ins past a few a minute pace
/// every sign-in (see [`Pacer`]).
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

    let peer = request
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|info| info.0.ip());
    let client = client_address(
        peer,
        request.headers(),
        TRUSTED_PROXIES.get().map_or(&[], Vec::as_slice),
    );
    let sessions = super::csrf::sessions_sent(request.headers());
    let foreign = from_another_site(request.headers());
    match refused_sign_in(
        &PACER,
        client,
        auth_header,
        &expected_password,
        &sessions,
        foreign,
    )
    .await
    {
        None => {
            // (a browser, which asks for a page: the one whose sessions are
            // noted, and so renewed; never a script, e.g. one signing in
            // with no cookie jar, whose sessions, one per request, would
            // push the admin's out, nor one with a jar, whose forms a
            // renewal on every page would expire)
            let browser = is_browser(request.headers());
            let renew = sign_in_plan(&PACER, &sessions, foreign, browser);
            let mut request = request;
            if renew {
                request.extensions_mut().insert(super::csrf::RenewSession);
            }
            // (the session this browser is known by, its forms' tokens made
            // for it: never another of the same name, e.g. one a sibling
            // subdomain set, sent ahead of it)
            if let Some(session) = PACER.known_of(&sessions) {
                request
                    .extensions_mut()
                    .insert(super::csrf::PreferredSession(session));
            }
            // (a session the browser kept, known: kept fresh, so the oldest
            // forgotten is the least used, never the admin's own)
            let sent = super::csrf::sessions_sent(request.headers());
            let response = next.run(request).await;
            note_sign_in(
                &PACER,
                sent,
                super::csrf::session_issued(response.headers()),
                browser,
                foreign,
                client,
            );
            response
        }
        Some(refused) => refused,
    }
}

/// Notes a right sign-in's sessions (see [`Pacer`]): those it `sent`
/// already known, kept fresh, so the oldest forgotten is the least used,
/// never the admin's own, and those offered, sent back, known from now on;
/// and the one its response `issued`, offered, only to a `browser`: known
/// once sent back, never from a script signing in with no cookie jar,
/// whose sessions, one per request, would push the admin's out (and at
/// most [`MOST_OFFERED_EACH`] to each `client`). From another site
/// (`foreign`), none it sent is made known.
fn note_sign_in(
    pacer: &Pacer,
    sent: Vec<String>,
    issued: Option<String>,
    browser: bool,
    foreign: bool,
    client: Option<std::net::IpAddr>,
) {
    for session in sent {
        if pacer.refresh(&session) {
            // (kept fresh, never put back if forgotten meanwhile)
        } else if !foreign {
            pacer.sent_back(&session);
        }
    }
    if let Some(session) = issued.filter(|_| browser) {
        pacer.offer(session, client);
    }
}

/// Whether a request whose credentials were right, sending `sessions`, is
/// given a new session on its page, to be known by (see [`Pacer`]): one
/// known by none, e.g. after a restart, so it is known before any flood of
/// failed sign-ins starts (its open forms then expire, once, as a new
/// browser's would); never one from another site (`foreign`), so no page
/// can expire the admin's forms at will, nor a script (not a `browser`),
/// whose sessions are never noted, so would be renewed on every page. A
/// session offered on an earlier sign-in and sent back now, not from
/// another site, is known from now on, first, so its browser is never
/// renewed again and again. Never a session it merely sent made known,
/// even a `__Host-` one: another service on the same host, on another
/// port, could have set it.
fn sign_in_plan(pacer: &Pacer, sessions: &[String], foreign: bool, browser: bool) -> bool {
    if !foreign {
        for session in sessions {
            pacer.sent_back(session);
        }
    }
    browser && !foreign && !pacer.signed_in(sessions)
}

/// A client as the log names it: an IPv6 one with its /64 (the whole
/// network counted, see [`client_address`]), never read as one host
fn client_label(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V6(_) => format!("{ip}/64"),
        std::net::IpAddr::V4(_) => ip.to_string(),
    }
}

/// Whether a request is a browser's page load (`Sec-Fetch-Dest: document`):
/// the one whose sessions are noted, and so renewed; never a script, e.g.
/// a monitor asking for the page with no cookie jar, whose sessions, one
/// per request, would push the admin's out, nor one with a jar, whose
/// forms a renewal on every page would expire. Browsers send it only over
/// HTTPS or to localhost: one that sends none is taken for a browser if
/// it asks for a page and sends a session cookie (so known from its second
/// page, its first page's forms then expired once).
fn is_browser(headers: &axum::http::HeaderMap) -> bool {
    match headers.get("sec-fetch-dest") {
        Some(dest) => dest.as_bytes() == b"document",
        // (none sent, as a browser sends none over plain HTTP but to
        // localhost: one asking for a page with a session cookie, so never
        // a monitor with no cookie jar; known from its second page on)
        None => {
            headers
                .get_all(axum::http::header::ACCEPT)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|accept| accept.contains("text/html"))
                && !super::csrf::sessions_sent(headers).is_empty()
        }
    }
}

/// Whether a browser says this request came from another site
/// (`Sec-Fetch-Site`), e.g. a page navigating to the web UI with
/// credentials in its URL: its session never skips the turn, nor is
/// forgotten when they are wrong, so no page can drop the admin's.
/// Browsers send it only over HTTPS or to localhost: over plain HTTP to
/// another host, such a page goes untold (reach the web UI over HTTPS)
fn from_another_site(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get("sec-fetch-site")
        .is_some_and(|site| !matches!(site.as_bytes(), b"same-origin" | b"none"))
}

/// The answer refusing the `Authorization` header `auth_header`, if it does
/// not sign in with `expected_password`, paced by `pacer` (401, or 429
/// while too many wait their turn; a failure is counted); none: signed in
async fn refused_sign_in(
    pacer: &Pacer,
    client: Option<std::net::IpAddr>,
    auth_header: Option<&str>,
    expected_password: &str,
    sessions: &[String],
    foreign: bool,
) -> Option<Response<Body>> {
    // (from another site: never known, so its session, never forgotten
    // either, is never dropped by a page that sends wrong credentials)
    // (one offered on a right sign-in, sent back: known now, before its
    // turn, never made to win a paced turn twice; it went out only in the
    // answer to right credentials)
    if !foreign {
        for session in sessions {
            pacer.sent_back(session);
        }
    }
    // (from another site: counted apart, see [`Key`])
    let counted = Key { client, foreign };
    // (known: past the turn, but only so many of its requests at once,
    // each held until checked)
    let unturned = if foreign {
        None
    } else {
        pacer
            .known_of(sessions)
            .and_then(|session| pacer.past_the_turn(session))
    };
    let known = unturned.is_some();
    let Some(encoded) = auth_header.and_then(basic_credentials) else {
        // (none: asked for, which tells nothing, nor counts)
        return Some(unauthorized_response(None));
    };
    // (checked in turn while sign-ins are paced, before any of its checks)
    // (a browser already signed in (`known`) never waits)
    // (its turn held until its credentials are checked and counted)
    let turn = if known {
        None
    } else {
        Some(pacer.take_turn(counted).await)
    };
    if matches!(turn, Some(None)) {
        return Some(
            Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header(header::RETRY_AFTER, "5")
                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(Body::from(
                    "Too many sign-ins at once after many failed ones: try again shortly.",
                ))
                .unwrap(),
        );
    }
    let credentials = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()
        .and_then(|decoded| String::from_utf8(decoded).ok());
    let Some(credentials) = credentials else {
        pacer.failed(counted);
        if !foreign {
            pacer.forget(sessions);
        }
        return Some(unauthorized_response(None));
    };
    // Parse username:password
    let mut parts = credentials.splitn(2, ':');
    let username = parts.next().unwrap_or("");
    let password = parts.next().unwrap_or("");
    // Verify credentials (constant-time comparison for password)
    if username == ADMIN_USERNAME && constant_time_eq(password, expected_password) {
        None
    } else {
        pacer.failed(counted);
        // (its session, if known, known no more: never another unpaced
        // guess with it)
        if !foreign {
            pacer.forget(sessions);
        }
        Some(unauthorized_response(None))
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

/// The encoded credentials of a `Basic` Authorization header, its scheme
/// matched in any case (RFC 7235: auth schemes are case-insensitive)
fn basic_credentials(header: &str) -> Option<&str> {
    let (scheme, encoded) = header.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("basic")
        .then(|| encoded.trim_start())
}

/// Constant-time string comparison to prevent timing attacks
fn constant_time_eq(a: &str, b: &str) -> bool {
    use sha2::Digest as _;
    use subtle::ConstantTimeEq;
    // (digests compared, of one length whatever the strings': the time
    // never tells the password's length)
    sha2::Sha256::digest(a.as_bytes())
        .ct_eq(&sha2::Sha256::digest(b.as_bytes()))
        .into()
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
    #[tokio::test(start_paused = true)]
    async fn a_failed_sign_in_counts_towards_pacing() {
        use base64::Engine as _;
        let pacer = super::Pacer::new();
        let basic = |creds: &str| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(creds)
            )
        };
        let status =
            |r: Option<axum::http::Response<axum::body::Body>>| r.map(|r| r.status().as_u16());
        // (none given: asked for, never counted)
        assert_eq!(
            status(super::refused_sign_in(&pacer, None, None, "pw", &[], false).await),
            Some(401)
        );
        assert_eq!(pacer.recent_failures(None), 0);
        // (right: in, never counted)
        let right = basic("admin:pw");
        assert_eq!(
            status(super::refused_sign_in(&pacer, None, Some(&right), "pw", &[], false).await),
            None
        );
        assert_eq!(pacer.recent_failures(None), 0);
        // (wrong, or not base64: counted)
        let wrong = basic("admin:guess");
        assert_eq!(
            status(super::refused_sign_in(&pacer, None, Some(&wrong), "pw", &[], false).await),
            Some(401)
        );
        assert_eq!(
            status(super::refused_sign_in(&pacer, None, Some("Basic %%%"), "pw", &[], false).await),
            Some(401)
        );
        assert_eq!(pacer.recent_failures(None), 2);
        // (paced: the right one waits its turn too, so its timing tells
        // nothing before it is answered)
        for _ in 0..super::FREE_FAILURES {
            pacer.failed(None);
        }
        let start = tokio::time::Instant::now();
        assert_eq!(
            status(super::refused_sign_in(&pacer, None, Some(&right), "pw", &[], false).await),
            None
        );
        assert!(start.elapsed() >= super::CHECK_PACE);
        // (a browser already signed in: never waits, so a flood of failed
        // sign-ins never shuts the admin out; its failures still counted)
        let session = vec!["k".repeat(32)];
        pacer.sign_in(session[0].clone());
        let start = tokio::time::Instant::now();
        assert_eq!(
            status(super::refused_sign_in(&pacer, None, Some(&right), "pw", &session, false).await),
            None
        );
        let failed = pacer.recent_failures(None);
        assert_eq!(
            status(super::refused_sign_in(&pacer, None, Some(&wrong), "pw", &session, false).await),
            Some(401)
        );
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
        assert_eq!(pacer.recent_failures(None), failed + 1);
        // (that failure forgets its session: a leaked one buys no more unpaced
        // guess, the next waits its turn)
        assert!(!pacer.signed_in(&session));
        let start = tokio::time::Instant::now();
        assert_eq!(
            status(super::refused_sign_in(&pacer, None, Some(&wrong), "pw", &session, false).await),
            Some(401)
        );
        assert!(start.elapsed() >= super::CHECK_PACE);
        // (those from other sites, counted apart, paced too)
        for _ in 0..=super::FREE_FAILURES {
            pacer.failed(super::Key {
                client: None,
                foreign: true,
            });
        }
        // (one offered on a right sign-in, sent back: known before its
        // turn, never waiting; from another site, it waits)
        let offered = vec!["o".repeat(32)];
        pacer.offer(offered[0].clone(), None);
        // (from another site with wrong credentials: never made known)
        assert_eq!(
            status(super::refused_sign_in(&pacer, None, Some(&wrong), "pw", &offered, true).await),
            Some(401)
        );
        assert!(!pacer.signed_in(&offered));
        let start = tokio::time::Instant::now();
        assert_eq!(
            status(super::refused_sign_in(&pacer, None, Some(&right), "pw", &offered, true).await),
            None
        );
        assert!(start.elapsed() >= super::CHECK_PACE);
        let start = tokio::time::Instant::now();
        assert_eq!(
            status(super::refused_sign_in(&pacer, None, Some(&right), "pw", &offered, false).await),
            None
        );
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
        // (from another site, e.g. a page navigating with credentials in
        // its URL: its known session waits its turn, and is never
        // forgotten when they are wrong)
        pacer.sign_in(session[0].clone());
        let start = tokio::time::Instant::now();
        assert_eq!(
            status(super::refused_sign_in(&pacer, None, Some(&wrong), "pw", &session, true).await),
            Some(401)
        );
        assert!(start.elapsed() >= super::CHECK_PACE);
        assert!(pacer.signed_in(&session));
        assert_eq!(
            status(
                super::refused_sign_in(&pacer, None, Some("Basic %%%"), "pw", &session, true).await
            ),
            Some(401)
        );
        assert!(pacer.signed_in(&session));
    }

    #[tokio::test(start_paused = true)]
    async fn a_known_session_passes_the_turn_only_so_many_at_once() {
        let pacer = super::Pacer::new();
        let session = "k".repeat(32);
        pacer.sign_in(session.clone());
        let held: Vec<_> = (0..super::MOST_UNTURNED)
            .map(|_| pacer.past_the_turn(session.clone()).unwrap())
            .collect();
        assert!(pacer.past_the_turn(session.clone()).is_none());
        // (so many in flight: the next waits its turn as any, when paced)
        for _ in 0..=super::FREE_FAILURES {
            pacer.failed(None);
        }
        let right = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("admin:pw")
        );
        let start = tokio::time::Instant::now();
        assert!(
            super::refused_sign_in(
                &pacer,
                None,
                Some(&right),
                "pw",
                std::slice::from_ref(&session),
                false
            )
            .await
            .is_none()
        );
        assert!(start.elapsed() >= super::CHECK_PACE);
        // (one checked: its place given up)
        drop(held);
        assert!(pacer.unturned.lock().unwrap().as_ref().unwrap().is_empty());
        let start = tokio::time::Instant::now();
        assert!(
            super::refused_sign_in(
                &pacer,
                None,
                Some(&right),
                "pw",
                std::slice::from_ref(&session),
                false
            )
            .await
            .is_none()
        );
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn failures_sent_from_other_sites_are_counted_apart() {
        let pacer = super::Pacer::new();
        let wrong = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("admin:guess")
        );
        for _ in 0..=super::FREE_FAILURES {
            let _ = super::refused_sign_in(&pacer, None, Some(&wrong), "pw", &[], true).await;
        }
        // (the admin's own count untouched; those from other sites paced)
        assert!(!pacer.pacing(None));
        let foreign = super::Key {
            client: None,
            foreign: true,
        };
        assert!(pacer.pacing(foreign));
        let start = tokio::time::Instant::now();
        let _ = super::refused_sign_in(&pacer, None, Some(&wrong), "pw", &[], true).await;
        assert!(start.elapsed() >= super::CHECK_PACE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_forgotten_session_is_never_made_known_again_by_its_use() {
        let pacer = super::Pacer::new();
        let id = |c: char| c.to_string().repeat(32);
        pacer.sign_in(id('l'));
        pacer.offer(id('o'), None);
        // (forgotten, e.g. by a wrong guess with it, as a right request
        // with it is noted: never put back)
        pacer.forget(&[id('l'), id('o')]);
        super::note_sign_in(&pacer, vec![id('l'), id('o')], None, true, false, None);
        assert!(!pacer.signed_in(&[id('l')]));
        assert!(!pacer.signed_in(&[id('o')]));
        assert!(!pacer.refresh(&id('l')));
        // (known: refreshed)
        pacer.sign_in(id('k'));
        tokio::time::advance(super::SIGNED_IN_FOR / 2).await;
        assert!(pacer.refresh(&id('k')));
        tokio::time::advance(super::SIGNED_IN_FOR / 2).await;
        assert!(pacer.signed_in(&[id('k')]));
    }

    #[test]
    fn a_client_is_logged_with_its_network() {
        assert_eq!(
            super::client_label("2001:db8:1:2::".parse().unwrap()),
            "2001:db8:1:2::/64"
        );
        assert_eq!(
            super::client_label("192.0.2.1".parse().unwrap()),
            "192.0.2.1"
        );
    }

    #[test]
    fn a_browsers_page_load_is_told_apart() {
        let with = |dest: &'static str| {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert("sec-fetch-dest", axum::http::HeaderValue::from_static(dest));
            headers
        };
        assert!(super::is_browser(&with("document")));
        assert!(!super::is_browser(&with("empty")));
        let mut html = axum::http::HeaderMap::new();
        html.insert(
            axum::http::header::ACCEPT,
            axum::http::HeaderValue::from_static("text/html"),
        );
        // (no Sec-Fetch-Dest, as over plain HTTP: a page asked for with a
        // session cookie, never without one, as a monitor with no jar)
        assert!(!super::is_browser(&html));
        html.insert(
            axum::http::header::COOKIE,
            axum::http::HeaderValue::from_str(&format!(
                "{}={}",
                super::super::csrf::SESSION_COOKIE,
                "c".repeat(32)
            ))
            .unwrap(),
        );
        assert!(super::is_browser(&html));
        // (text/html in a second Accept line: read too)
        let mut split = axum::http::HeaderMap::new();
        split.append(
            axum::http::header::ACCEPT,
            axum::http::HeaderValue::from_static("application/xhtml+xml"),
        );
        split.append(
            axum::http::header::ACCEPT,
            axum::http::HeaderValue::from_static("text/html"),
        );
        split.insert(
            axum::http::header::COOKIE,
            html[axum::http::header::COOKIE].clone(),
        );
        assert!(super::is_browser(&split));
        let mut page = with("empty");
        page.insert(
            axum::http::header::ACCEPT,
            axum::http::HeaderValue::from_static("text/html"),
        );
        page.insert(
            axum::http::header::COOKIE,
            html[axum::http::header::COOKIE].clone(),
        );
        assert!(!super::is_browser(&page));
    }

    #[test]
    fn proxy_headers_are_believed_from_trusted_proxies_once_set() {
        let ip = |s: &str| Some(s.parse::<std::net::IpAddr>().unwrap());
        let trusted: Vec<ipnet::IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        assert!(super::believed_from(ip("203.0.113.9"), &[]));
        assert!(super::believed_from(None, &[]));
        assert!(super::believed_from(ip("10.0.0.5"), &trusted));
        assert!(super::believed_from(ip("::ffff:10.0.0.5"), &trusted));
        assert!(!super::believed_from(ip("203.0.113.9"), &trusted));
        assert!(!super::believed_from(None, &trusted));
    }

    #[tokio::test(start_paused = true)]
    async fn one_clients_offers_never_push_anothers_out() {
        let pacer = super::Pacer::new();
        let (admin, monitor) = (
            Some("192.0.2.1".parse().unwrap()),
            Some("192.0.2.2".parse().unwrap()),
        );
        pacer.offer("a".repeat(32), admin);
        for n in 0..super::MOST_SIGNED_IN * 2 {
            tokio::time::advance(std::time::Duration::from_millis(1)).await;
            pacer.offer(format!("{n:032}"), monitor);
        }
        let offered = pacer.offered.lock().unwrap();
        let offered = offered.as_ref().unwrap();
        assert!(offered.contains_key(&"a".repeat(32)));
        assert_eq!(offered.len(), super::MOST_OFFERED_EACH + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_table_of_paced_clients_is_bounded_still() {
        let pacer = super::Pacer::new();
        let addr = |n: u32| {
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                0x0a00_0000 + n,
            )))
        };
        for n in 0..super::HARD_MOST_CLIENTS as u32 + 10 {
            for _ in 0..=super::FREE_FAILURES {
                pacer.failed(addr(n));
            }
            // (all within the failure window: every one paced still)
            tokio::time::advance(std::time::Duration::from_millis(1)).await;
            assert!(
                pacer.clients.lock().unwrap().as_ref().unwrap().len() <= super::HARD_MOST_CLIENTS
            );
        }
        // (the oldest paced forgotten, the latest kept)
        assert!(
            !pacer
                .clients
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .contains_key(&super::Key::from(addr(0)))
        );
        assert!(pacer.pacing(addr(super::HARD_MOST_CLIENTS as u32 + 9)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_table_of_held_clients_past_its_bound_is_rescanned_seldom() {
        let pacer = super::Pacer::new();
        let addr = |n: u32| {
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                0x0a00_0000 + n,
            )))
        };
        let scanned_at = || pacer.scanned.lock().unwrap().map(|(_, len)| len);
        let mut holding = Vec::new();
        for n in 0..super::HARD_MOST_CLIENTS as u32 + 100 {
            holding.push(pacer.client(addr(n)));
        }
        // (the scan at the hard bound, none since for each new client)
        assert_eq!(scanned_at(), Some(super::HARD_MOST_CLIENTS));
        for n in 0..super::MOST_CLIENTS as u32 {
            holding.push(pacer.client(addr(0x0010_0000 + n)));
        }
        assert_eq!(
            scanned_at(),
            Some(super::HARD_MOST_CLIENTS + super::MOST_CLIENTS)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_paced_client_is_never_forgotten_for_a_flood() {
        let pacer = super::Pacer::new();
        let paced = Some("192.0.2.9".parse().unwrap());
        for _ in 0..=super::FREE_FAILURES {
            pacer.failed(paced);
        }
        tokio::time::advance(std::time::Duration::from_millis(1)).await;
        for n in 0..super::MOST_CLIENTS as u32 * 2 {
            let other = Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                0x0a00_0000 + n,
            )));
            pacer.failed(other);
        }
        assert!(pacer.pacing(paced));
    }

    #[test]
    fn a_request_from_another_site_is_told_apart() {
        let with = |site: &'static str| {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert("sec-fetch-site", axum::http::HeaderValue::from_static(site));
            headers
        };
        assert!(super::from_another_site(&with("cross-site")));
        assert!(super::from_another_site(&with("same-site")));
        assert!(!super::from_another_site(&with("same-origin")));
        assert!(!super::from_another_site(&with("none")));
        assert!(!super::from_another_site(&axum::http::HeaderMap::new()));
    }

    #[test]
    fn a_signed_in_browser_known_by_none_is_given_a_session_while_paced() {
        let pacer = super::Pacer::new();
        let id = |c: char| c.to_string().repeat(32);
        // (known by none, e.g. after a restart, a __Host- one it sent
        // included: renewed, paced or not, so it is known before a flood;
        // from another site, never, so no page expires its forms at will)
        assert!(super::sign_in_plan(&pacer, &[id('u')], false, true));
        assert!(!super::sign_in_plan(&pacer, &[id('u')], true, true));
        for _ in 0..=super::FREE_FAILURES {
            pacer.failed(None);
        }
        assert!(super::sign_in_plan(&pacer, &[id('u')], false, true));
        assert!(!super::sign_in_plan(&pacer, &[id('u')], true, true));
        // (known: left, from anywhere)
        pacer.sign_in(id('k'));
        assert!(!super::sign_in_plan(&pacer, &[id('k')], false, true));
        assert!(!super::sign_in_plan(&pacer, &[id('k')], true, true));
        // (a script, never noted: never renewed, its forms kept)
        assert!(!super::sign_in_plan(&pacer, &[id('u')], false, false));
        // (one offered, sent back from another site: never made known)
        pacer.offer(id('f'), None);
        super::sign_in_plan(&pacer, &[id('f')], true, true);
        super::note_sign_in(&pacer, vec![id('f')], None, true, true, None);
        assert!(!pacer.signed_in(&[id('f')]));
        // (the one its renewal offered, sent back: known at once, never
        // renewed again)
        pacer.offer(id('o'), None);
        assert!(!super::sign_in_plan(&pacer, &[id('o')], false, true));
        assert!(pacer.signed_in(&[id('o')]));
    }

    #[test]
    fn the_known_session_of_several_is_found() {
        let pacer = super::Pacer::new();
        let (planted, issued) = ("p".repeat(32), "x".repeat(32));
        pacer.sign_in(issued.clone());
        assert_eq!(
            pacer.known_of(&[planted.clone(), issued.clone()]),
            Some(issued)
        );
        assert_eq!(pacer.known_of(&[planted]), None);
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_session_issued_on_sign_in_is_known_for_a_while() {
        let pacer = super::Pacer::new();
        let (issued, other) = ("a".repeat(32), "b".repeat(32));
        assert!(!pacer.signed_in(std::slice::from_ref(&issued)));
        pacer.sign_in(issued.clone());
        assert!(pacer.signed_in(&[other.clone(), issued.clone()]));
        assert!(!pacer.signed_in(&[other]));
        tokio::time::sleep(super::SIGNED_IN_FOR).await;
        assert!(!pacer.signed_in(&[issued]));
        // (never more kept than the bound)
        for n in 0..super::MOST_SIGNED_IN + 5 {
            pacer.sign_in(format!("{n:032}"));
            tokio::time::advance(std::time::Duration::from_millis(1)).await;
        }
        assert_eq!(
            pacer.signed_in.lock().unwrap().as_ref().unwrap().len(),
            super::MOST_SIGNED_IN
        );
        assert!(!pacer.signed_in(&[format!("{:032}", 0)]));
        assert!(pacer.signed_in(&[format!("{:032}", super::MOST_SIGNED_IN + 4)]));
        // (one known kept fresh in a full table: none other forgotten)
        pacer.sign_in(format!("{:032}", super::MOST_SIGNED_IN + 4));
        assert!(pacer.signed_in(&[format!("{:032}", 5)]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_sign_in_notes_its_browsers_sessions_only() {
        let pacer = super::Pacer::new();
        let id = |c: char| c.to_string().repeat(32);
        // (issued to a script: never noted; to a browser: known once sent
        // back, never before)
        super::note_sign_in(&pacer, vec![], Some(id('s')), false, false, None);
        super::note_sign_in(&pacer, vec![id('s')], None, true, false, None);
        assert!(!pacer.signed_in(&[id('s')]));
        super::note_sign_in(&pacer, vec![], Some(id('b')), true, false, None);
        assert!(!pacer.signed_in(&[id('b')]));
        assert!(
            pacer
                .offered
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .contains_key(&id('b'))
        );
        super::note_sign_in(&pacer, vec![id('b')], None, true, false, None);
        assert!(pacer.signed_in(&[id('b')]));
        assert!(
            !pacer
                .offered
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .contains_key(&id('b'))
        );
        super::note_sign_in(&pacer, vec![], Some(id('h')), true, false, None);
        super::note_sign_in(&pacer, vec![id('h')], None, true, false, None);
        // (one sent, unknown, even a __Host- one: never)
        super::note_sign_in(&pacer, vec![id('u')], None, true, false, None);
        assert!(!pacer.signed_in(&[id('u')]));
        // (one sent, known: kept fresh, never the oldest forgotten)
        tokio::time::advance(super::SIGNED_IN_FOR / 2).await;
        super::note_sign_in(&pacer, vec![id('b')], None, true, false, None);
        tokio::time::advance(super::SIGNED_IN_FOR / 2).await;
        assert!(pacer.signed_in(&[id('b')]));
        assert!(!pacer.signed_in(&[id('h')]));
    }

    #[tokio::test(start_paused = true)]
    async fn one_clients_failures_never_pace_another() {
        let pacer = super::Pacer::new();
        let attacker = Some("192.0.2.7".parse().unwrap());
        let admin = Some("198.51.100.1".parse().unwrap());
        for _ in 0..=super::FREE_FAILURES {
            pacer.failed(attacker);
        }
        assert!(pacer.pacing(attacker));
        assert!(!pacer.pacing(admin));
        let start = tokio::time::Instant::now();
        assert!(pacer.take_turn(admin).await.is_some());
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
        assert!(pacer.take_turn(attacker).await.is_some());
        assert!(start.elapsed() >= super::CHECK_PACE);
        // (never more clients kept than the bound: past it, one with no
        // failure forgotten, the attacker's kept)
        for n in 0..super::MOST_CLIENTS as u32 {
            let _ = pacer.client(Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                0x0a00_0000 + n,
            ))));
        }
        let kept = pacer.clients.lock().unwrap().as_ref().unwrap().len();
        assert!(kept <= super::MOST_CLIENTS, "{kept}");
        assert!(pacer.pacing(attacker));
    }

    #[tokio::test(start_paused = true)]
    async fn sign_ins_at_once_never_pass_the_free_failures_together() {
        let pacer = super::Pacer::new();
        for _ in 0..super::FREE_FAILURES {
            pacer.failed(None);
        }
        // (the last free one, not yet checked: the next, at once, waits
        // its turn, as if that one had failed)
        let start = tokio::time::Instant::now();
        let last = pacer.take_turn(None).await;
        assert!(last.is_some());
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
        assert!(pacer.take_turn(None).await.is_some());
        assert!(start.elapsed() >= super::CHECK_PACE);
        // (held back for one in flight, not for failures: never logged as
        // over the failures)
        assert!(
            !pacer
                .client(None)
                .warned
                .load(std::sync::atomic::Ordering::SeqCst)
        );
        // (that one checked and right: the next free again)
        drop(last);
        let start = tokio::time::Instant::now();
        assert!(pacer.take_turn(None).await.is_some());
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_held_by_a_request_is_never_forgotten() {
        let pacer = super::Pacer::new();
        let addr = |n: u32| {
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                0x0a00_0000 + n,
            )))
        };
        let held_addr = Some("192.0.2.9".parse().unwrap());
        // (its sign-in let through, not yet checked: held)
        let held = pacer.take_turn(held_addr).await.unwrap();
        for n in 0..super::MOST_CLIENTS as u32 {
            let _ = pacer.client(addr(n));
        }
        assert!(
            pacer
                .clients
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .contains_key(&super::Key::from(held_addr))
        );
        drop(held);
        // (a paced one in its turn, past its wait: its place among the
        // waiting kept until it is checked)
        for _ in 0..=super::FREE_FAILURES {
            pacer.failed(held_addr);
        }
        let turn = pacer.take_turn(held_addr).await.unwrap();
        let client = pacer.client(held_addr);
        assert_eq!(client.waiting.load(std::sync::atomic::Ordering::SeqCst), 1);
        drop(turn);
        assert_eq!(client.waiting.load(std::sync::atomic::Ordering::SeqCst), 0);
        // (a table full of held clients: a new one, e.g. the admin's, gets
        // its own count, unpaced, the table grown by it alone)
        let pacer = super::Pacer::new();
        let holding: Vec<_> = (0..super::MOST_CLIENTS as u32)
            .map(|n| pacer.client(addr(n)))
            .collect();
        let start = tokio::time::Instant::now();
        assert!(pacer.take_turn(held_addr).await.is_some());
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
        assert_eq!(
            pacer.clients.lock().unwrap().as_ref().unwrap().len(),
            super::MOST_CLIENTS + 1
        );
        // (none held now, but scanned a moment ago: not again within the
        // second, the table only grown; then scanned, those forgotten)
        drop(holding);
        let _ = pacer.client(Some("192.0.2.10".parse().unwrap()));
        assert_eq!(
            pacer.clients.lock().unwrap().as_ref().unwrap().len(),
            super::MOST_CLIENTS + 2
        );
        tokio::time::advance(super::RESCAN_EVERY).await;
        let _ = pacer.client(Some("192.0.2.11".parse().unwrap()));
        assert_eq!(pacer.clients.lock().unwrap().as_ref().unwrap().len(), 1);
    }

    #[test]
    fn a_flood_of_new_clients_never_grows_the_table_past_its_bound() {
        let pacer = super::Pacer::new();
        for n in 0..(super::MOST_CLIENTS as u32 * 3) {
            let _ = pacer.client(Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                0x0a00_0000 + n,
            ))));
            assert!(pacer.clients.lock().unwrap().as_ref().unwrap().len() <= super::MOST_CLIENTS);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_table_full_of_failing_clients_never_paces_a_new_one() {
        let pacer = super::Pacer::new();
        let addr = |n: u32| {
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                0x0a00_0000 + n,
            )))
        };
        // (a flood from many addresses, each with a failure, none paced:
        // a paced one is never forgotten, see the test after)
        for n in 0..super::MOST_CLIENTS as u32 {
            pacer.failed(addr(n));
            tokio::time::advance(std::time::Duration::from_millis(1)).await;
        }
        // (the admin, new: its own count, never paced, never the shared one)
        let admin = Some("198.51.100.1".parse().unwrap());
        assert!(!pacer.pacing(admin));
        let start = tokio::time::Instant::now();
        assert!(pacer.take_turn(admin).await.is_some());
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
        let clients = pacer.clients.lock().unwrap();
        let clients = clients.as_ref().unwrap();
        assert!(
            clients.len() <= super::MOST_CLIENTS * 3 / 4 + 1,
            "{}",
            clients.len()
        );
        assert!(!clients.contains_key(&super::Key::from(None)));
        // (the oldest failing forgotten first, the latest kept)
        assert!(!clients.contains_key(&super::Key::from(addr(0))));
        assert!(clients.contains_key(&super::Key::from(addr(super::MOST_CLIENTS as u32 - 1))));
    }

    #[test]
    fn a_client_is_its_peer_or_whom_a_trusted_proxy_names() {
        let headers = |forwarded: &str| {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(
                "x-forwarded-for",
                axum::http::HeaderValue::from_str(forwarded).unwrap(),
            );
            headers
        };
        let ip = |s: &str| Some(s.parse::<std::net::IpAddr>().unwrap());
        let proxy = ip("10.0.0.5");
        let trusted: Vec<ipnet::IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        // (no peer: none)
        assert_eq!(
            super::client_address(None, &headers("1.2.3.4"), &trusted),
            None
        );
        // (from an untrusted peer: the peer, whatever it forwards)
        assert_eq!(
            super::client_address(ip("203.0.113.9"), &headers("1.2.3.4"), &trusted),
            ip("203.0.113.9")
        );
        // (from a trusted proxy: the nearest address it was not reached
        // from by another trusted one, never one the client wrote further
        // left)
        assert_eq!(
            super::client_address(proxy, &headers("6.6.6.6, 198.51.100.4, 10.1.1.1"), &trusted),
            ip("198.51.100.4")
        );
        // (with none trusted: the peer)
        assert_eq!(
            super::client_address(proxy, &headers("198.51.100.4"), &[]),
            proxy
        );
        // (an entry the client wrote that is not text: the proxy's own
        // still read)
        let mut bytes = axum::http::HeaderMap::new();
        bytes.insert(
            "x-forwarded-for",
            axum::http::HeaderValue::from_bytes(b"\xff, 198.51.100.4").unwrap(),
        );
        assert_eq!(
            super::client_address(proxy, &bytes, &trusted),
            ip("198.51.100.4")
        );
        // (a network of IPv4-mapped addresses wider than /96: an IPv4
        // proxy, as a dual-stack listener gives it, trusted)
        let mapped_net: Vec<ipnet::IpNet> = vec!["::ffff:0:0/80".parse().unwrap()];
        assert_eq!(
            super::client_address(ip("::ffff:10.0.0.5"), &headers("198.51.100.4"), &mapped_net),
            ip("198.51.100.4")
        );
        // (an empty entry passed over; a zone dropped)
        assert_eq!(
            super::client_address(proxy, &headers("198.51.100.4, , 10.1.1.1"), &trusted),
            ip("198.51.100.4")
        );
        assert_eq!(
            super::client_address(proxy, &headers("fe80::1%eth0"), &trusted),
            ip("fe80::")
        );
        // (garbage: not read past)
        assert_eq!(
            super::client_address(proxy, &headers("198.51.100.4, junk"), &trusted),
            proxy
        );
        // (a dual-stack listener's v4-mapped proxy: trusted as IPv4)
        assert_eq!(
            super::client_address(ip("::ffff:10.0.0.5"), &headers("198.51.100.4"), &trusted),
            ip("198.51.100.4")
        );
        // (entries with ports or brackets, as some proxies write them)
        assert_eq!(
            super::client_address(proxy, &headers("198.51.100.4:4711"), &trusted),
            ip("198.51.100.4")
        );
        assert_eq!(
            super::client_address(proxy, &headers("[2001:db8::1]:443"), &trusted),
            ip("2001:db8::")
        );
        assert_eq!(
            super::client_address(proxy, &headers("[2001:db8::1]"), &trusted),
            ip("2001:db8::")
        );
        // (an IPv6 client by its /64; a v4-mapped one as IPv4)
        assert_eq!(
            super::client_address(
                ip("2001:db8:1:2:aaaa::1"),
                &axum::http::HeaderMap::new(),
                &[]
            ),
            ip("2001:db8:1:2::")
        );
        assert_eq!(
            super::client_address(ip("::ffff:192.0.2.1"), &axum::http::HeaderMap::new(), &[]),
            ip("192.0.2.1")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn many_failed_sign_ins_pace_every_check() {
        let pacer = std::sync::Arc::new(super::Pacer::new());
        // (a few failures: no wait)
        for _ in 0..super::FREE_FAILURES {
            pacer.failed(None);
        }
        let start = tokio::time::Instant::now();
        assert!(pacer.take_turn(None).await.is_some());
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
        // (past them: each check in turn, a quarter second each, so four
        // at once take a second, right or wrong)
        pacer.failed(None);
        let start = tokio::time::Instant::now();
        let turns: Vec<_> = (0..4)
            .map(|_| {
                let pacer = pacer.clone();
                tokio::spawn(async move { pacer.take_turn(None).await.is_some() })
            })
            .collect();
        for turn in turns {
            assert!(turn.await.unwrap());
        }
        assert!(
            start.elapsed() >= super::CHECK_PACE * 4,
            "{:?}",
            start.elapsed()
        );
        // (too many waiting: told to retry at once, never checked)
        let waiters: Vec<_> = (0..super::MOST_WAITING)
            .map(|_| {
                let pacer = pacer.clone();
                tokio::spawn(async move { pacer.take_turn(None).await.is_some() })
            })
            .collect();
        tokio::task::yield_now().await;
        while pacer
            .client(None)
            .waiting
            .load(std::sync::atomic::Ordering::SeqCst)
            < super::MOST_WAITING
        {
            tokio::task::yield_now().await;
        }
        assert!(pacer.take_turn(None).await.is_none());
        for waiter in waiters {
            assert!(waiter.await.unwrap());
        }
        assert_eq!(
            pacer
                .client(None)
                .waiting
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        // (a minute with no failure: unpaced again)
        tokio::time::sleep(super::FAILURE_WINDOW).await;
        let start = tokio::time::Instant::now();
        assert!(pacer.take_turn(None).await.is_some());
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
    }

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

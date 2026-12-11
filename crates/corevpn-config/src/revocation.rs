//! Client certificate revocation
//!
//! Clients are identified by certificate Common Name. Each client
//! certificate also carries a revocation *generation* (see
//! [`corevpn_crypto::CertificateIdentity::revocation_generation`]).
//! Revoking a name revokes every generation issued to it so far; a reissue
//! gets the next generation and is valid. Nothing depends on clocks, so
//! hosts that issue and revoke need not agree on the time.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{ConfigError, Result};

/// Whether `name` can be a client name (certificate Common Name) to revoke:
/// non-empty, at most 64 characters, no surrounding whitespace and no
/// control characters. Names are matched exactly, so a name is rejected
/// rather than rewritten (a rewritten name would match no certificate).
pub fn is_valid_client_name(name: &str) -> bool {
    !name.is_empty()
        && name.trim() == name
        && name.chars().count() <= 64
        && !name.chars().any(char::is_control)
}

/// How long to wait for another process holding the list's lock
const LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The least time a use waits to be let in by this process's others (see
/// `lock_in_tries`): only a bound against a stall, never one a short wait
/// (whose time counts once it is let in) or a busy moment reaches
const MIN_QUEUE_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

/// A revoked client
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedClient {
    /// Client name (certificate Common Name)
    pub name: String,
    /// Certificates for `name` with this generation or lower are revoked
    pub revoked_through_generation: u64,
}

/// The persisted list of revoked clients
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationList {
    /// Revoked clients, one entry per name
    #[serde(default)]
    pub revoked: Vec<RevokedClient>,
}

impl RevocationList {
    /// The lock file of the list at `path`: its extension replaced with
    /// `json.lock` (`revoked-clients.json.lock`), the name every release has
    /// locked, so older writers sharing a list lock the same file (lists
    /// named alike but for their extension share one: their writes then
    /// only wait for each other). Setup and the upgrade helper name it so
    /// too. An empty file there is taken for the lock, so a list must never
    /// be named as another's lock: one holding entries is refused (see
    /// [`lock_holds_data`](Self::lock_holds_data)), and the upgrade helper
    /// never takes a list a config names for a lock.
    pub fn lock_path_of(path: &Path) -> std::path::PathBuf {
        path.with_extension("json.lock")
    }

    /// Load the list; a missing or empty file is an empty list. Read
    /// without blocking and only from a regular file (see
    /// [`crate::generator::read_regular_file`]).
    pub fn load(path: &Path) -> Result<Self> {
        match crate::generator::read_regular_file(path, crate::REVOCATION_LIST_LIMIT) {
            Ok(text) if text.trim().is_empty() => Ok(Self::default()),
            Ok(text) => serde_json::from_str::<Self>(&text)
                .map(Self::collapsed)
                .map_err(|e| ConfigError::SerializationError(format!("{}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Run `f` on the list while holding the list's exclusive lock, so no
    /// revocation can happen in between (used to issue a certificate for
    /// the current generation).
    ///
    /// If the lock cannot be taken for where the list is (e.g. a read-only
    /// mount, as in a Kubernetes server pod), the list is read without it.
    /// That is safe: a revocation racing with issuance can only leave the
    /// new certificate revoked, never let a revoked one through. A lock
    /// another process holds (e.g. a revoke of this very name) is waited
    /// for, then refused: a config issued meanwhile would be revoked once it
    /// ends; once one wait timed out, later ones in this process are not
    /// waited again until the lock is taken (a stuck holder never queues
    /// every request behind a full wait). A lock refused for what it is
    /// (e.g. one with other names), which `update` refuses, is refused.
    pub fn with_lock<T>(path: &Path, f: impl FnOnce(&Self) -> Result<T>) -> Result<T> {
        Self::with_lock_within(path, LOCK_TIMEOUT, f)
    }

    fn with_lock_within<T>(
        path: &Path,
        timeout: std::time::Duration,
        f: impl FnOnce(&Self) -> Result<T>,
    ) -> Result<T> {
        // (a full wait, unless one for this list timed out on another holder
        // and the lock has not been taken since: then one short try, never
        // a full wait again, so a holder stuck for good never makes every
        // issue wait it out)
        let held = held_since();
        let key = list_key(path);
        let recently_held = held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&key);
        let wait = if recently_held {
            std::time::Duration::from_millis(50).min(timeout)
        } else {
            timeout
        };
        // (in short tries, the process-wide lock released between them: a
        // wait for another process's hold never queues this process's
        // revokes or other issues; held from the last try on, also when the
        // list is read past its lock, through `f`: a use running, e.g. an
        // issue signing its certificate, still queues the next, and that
        // time counts toward the cap of three times the wait)
        let (_in_process, taken, capped) = Self::lock_in_tries(path, wait, timeout * 3);
        // (a holder's wait ended by the cap, its last try a moment's, notes
        // nothing; any other outcome is noted, clearing a stale window)
        let stuck = if (capped && taken.as_ref().is_err_and(Self::held_by_another))
            || taken.as_ref().is_err_and(Self::queued_here)
        {
            false
        } else {
            Self::note_attempt(
                &mut held
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                &key,
                &taken,
            )
        };
        let taken = match taken {
            // (a holder stuck since: never told as a brief wait)
            Err(_) if stuck && recently_held => Err(ConfigError::IoError(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                format!(
                    "{} is still locked by another process, which has held it \
                     since an earlier wait of {:?} for it timed out",
                    RevocationList::lock_path_of(path).display(),
                    timeout
                ),
            ))),
            taken => taken,
        };
        let _lock = match taken {
            Ok(lock) => Some(lock),
            Err(e) if Self::held_by_another(&e) => return Err(e),
            // (one its place gives, e.g. a read-only mount: read past
            // quietly, as issuing only reads the list)
            Err(e) if Self::expected_lock_failure(&e) => {
                // (a lock file there that this user cannot open, e.g. one an
                // older install left another user's: every revocation fails
                // on it, so said aloud)
                let lock_path = RevocationList::lock_path_of(path);
                // (keyed before the notes are locked: a stat on a hung mount
                // never holds them)
                let lock_key = list_key(&lock_path);
                if Self::lock_denied(&e)
                    && lock_path.symlink_metadata().is_ok()
                    && denied_warned()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(lock_key)
                {
                    tracing::warn!(
                        "Reading {} without its lock: {e}; {} is there but this user \
                         cannot open it, so every revocation fails until it is this \
                         user's or removed",
                        path.display(),
                        lock_path.display()
                    );
                } else {
                    tracing::debug!("Reading {} without its lock: {e}", path.display());
                }
                None
            }
            // (a lock refused for what it is: refused, as `update` does)
            Err(e) => return Err(e),
        };
        f(&Self::load(path)?)
    }

    /// Whether `e`, a lock not taken, is another process holding it (see
    /// [`with_lock`](Self::with_lock)): one to retry, or to look for a stuck
    /// holder of the list's `.lock` file
    pub fn held_by_another(e: &ConfigError) -> bool {
        matches!(e, ConfigError::IoError(io) if io.kind() == std::io::ErrorKind::WouldBlock)
    }

    /// Whether `e`, a lock not taken, is one this user was denied opening
    /// the lock file there (never another refusal of the same kind, e.g.
    /// the list itself unreadable, its directory unwritable, or root's in a
    /// shared directory)
    pub fn lock_denied(e: &ConfigError) -> bool {
        matches!(e, ConfigError::IoError(io)
            if io.get_ref().is_some_and(|inner| inner.is::<LockDenied>()))
    }

    /// `e`, from opening the lock file there at `lock_path`: one this
    /// user was denied told by its type (see [`lock_denied`](Self::lock_denied)),
    /// its kind kept
    fn lock_open_error(lock_path: &Path, e: std::io::Error) -> ConfigError {
        // (a link there, never followed: a lock refused for what it is)
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return Self::bad_lock(format!(
                "{} is a symbolic link, never followed: remove it, and it is made afresh",
                lock_path.display()
            ));
        }
        // (anything else there that is no regular file, e.g. a FIFO with no
        // reader or a socket, whatever the open said (ENXIO, ENODEV, ...):
        // no lock, and removing it fixes it)
        #[cfg(unix)]
        if let Ok(there) = std::fs::symlink_metadata(lock_path) {
            let kind = there.file_type();
            if !kind.is_file() && !kind.is_symlink() && !kind.is_dir() {
                return Self::bad_lock(format!(
                    "{} is no regular file (e.g. a FIFO or socket): remove it, and it is \
                     made afresh",
                    lock_path.display()
                ));
            }
        }
        // (a directory there: no regular file)
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::EISDIR) {
            return Self::bad_lock(format!(
                "{} is a directory, no regular file: remove it, and it is made afresh",
                lock_path.display()
            ));
        }
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            ConfigError::IoError(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                LockDenied(format!("{} cannot be opened: {e}", lock_path.display())),
            ))
        } else {
            e.into()
        }
    }

    /// A lock file refused for what it is (a link, another name, no regular
    /// file), `what` saying which and that removing it fixes it (see
    /// [`lock_is_bad`](Self::lock_is_bad))
    fn bad_lock(what: String) -> ConfigError {
        ConfigError::IoError(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            BadLock(what),
        ))
    }

    /// Whether `e`, a lock not taken, is a lock file refused for what it
    /// is: a symbolic link, one with other names, or no regular file, which
    /// removing fixes (it is made afresh); never one to try again
    pub fn lock_is_bad(e: &ConfigError) -> bool {
        matches!(e, ConfigError::IoError(io)
            if io.get_ref().is_some_and(|inner| inner.is::<BadLock>()))
    }

    /// The refusal of `lock_path`, the lock of the list at `path`, which
    /// holds data (see [`lock_holds_data`](Self::lock_holds_data))
    fn not_a_lock(lock_path: &Path, path: &Path) -> ConfigError {
        ConfigError::IoError(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            NotALock(format!(
                "{} holds data (e.g. another revocation list), so it is not the lock of \
                 {}: name the lists so neither is the other's lock (its extension \
                 replaced by json.lock)",
                lock_path.display(),
                path.display()
            )),
        ))
    }

    /// Whether `e`, a lock not taken, is one whose lock file holds data, so
    /// is no lock (e.g. another list named as it): never one to try again
    pub fn lock_holds_data(e: &ConfigError) -> bool {
        matches!(e, ConfigError::IoError(io)
            if io.get_ref().is_some_and(|inner| inner.is::<NotALock>()))
    }

    /// Removes the stale lock file at `lock_path` (see
    /// [`lock_path_of`](Self::lock_path_of)), as the upgrade helper does
    /// with one an older install left another user's: only an empty regular
    /// file with no other name, opened without following a link or
    /// blocking (never through a link, nor at a FIFO or a device a user who
    /// can write its directory put there), taken without waiting (one held,
    /// e.g. by a revocation running now, is left: [`StaleLock::Held`]), and
    /// removed only while its name still leads to it. A revocation waiting
    /// for it then finds its name gone and takes the new one
    #[cfg(unix)]
    pub fn clear_stale_lock(lock_path: &Path) -> Result<StaleLock> {
        use nix::errno::Errno;
        use nix::fcntl::{AtFlags, OFlag, open, openat};
        use nix::sys::stat::{Mode, SFlag, fstatat};
        use nix::unistd::{UnlinkatFlags, unlinkat};
        use std::os::unix::fs::MetadataExt as _;
        let errno = |e: Errno| ConfigError::IoError(std::io::Error::from(e));
        let Some(name) = lock_path.file_name() else {
            return Err(ConfigError::ValidationError(format!(
                "{} names no file",
                lock_path.display()
            )));
        };
        let dir = lock_path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        // (its directory never through a link either, which a user who can
        // write the directory above it could put there, but one only root
        // could have: e.g. an admin's revocation directory moved to another
        // disk. Everything after is done in what was opened, never by its
        // name again)
        let dir_flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
        let dir = match open(dir, dir_flags | OFlag::O_NOFOLLOW, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::ELOOP | Errno::ENOTDIR) if root_placed_link(dir) => {
                open(dir, dir_flags, Mode::empty()).map_err(errno)?
            }
            Err(e) => return Err(errno(e)),
        };
        // (what is there looked at first, never opened unless a regular file:
        // opening a device, even never read, may act, e.g. rewind a tape)
        let seen = match fstatat(&dir, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
            Ok(seen) => seen,
            Err(Errno::ENOENT) => return Ok(StaleLock::Gone),
            Err(e) => return Err(errno(e)),
        };
        if SFlag::from_bits_truncate(seen.st_mode) & SFlag::S_IFMT != SFlag::S_IFREG {
            return Err(ConfigError::ValidationError(format!(
                "{} is not a regular file, so no lock: left as it is",
                lock_path.display()
            )));
        }
        // (read and write: an exclusive lock over NFS, emulated with fcntl
        // locks, needs a descriptor open for writing; nothing is written)
        let lock = match openat(
            &dir,
            name,
            OFlag::O_RDWR
                | OFlag::O_NOFOLLOW
                | OFlag::O_NONBLOCK
                | OFlag::O_NOCTTY
                | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => std::fs::File::from(fd),
            Err(Errno::ENOENT) => return Ok(StaleLock::Gone),
            Err(e) => return Err(errno(e)),
        };
        let meta = lock.metadata()?;
        // (the file looked at, never another put there since)
        #[allow(clippy::unnecessary_cast)]
        let same = seen.st_dev as u64 == meta.dev() && seen.st_ino as u64 == meta.ino();
        if !same {
            return Ok(StaleLock::Replaced);
        }
        if !meta.file_type().is_file() || meta.nlink() != 1 || meta.len() != 0 {
            return Err(ConfigError::ValidationError(format!(
                "{} is not an empty regular file with one name, so no lock: left as it is",
                lock_path.display()
            )));
        }
        match fs4::FileExt::try_lock(&lock) {
            Ok(()) => {}
            Err(fs4::TryLockError::WouldBlock) => return Ok(StaleLock::Held),
            Err(fs4::TryLockError::Error(e)) => return Err(e.into()),
        }
        // (its name still leading to what is held: else another's since)
        match fstatat(&dir, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
            #[allow(clippy::unnecessary_cast)]
            Ok(now) if now.st_dev as u64 == meta.dev() && now.st_ino as u64 == meta.ino() => {
                unlinkat(&dir, name, UnlinkatFlags::NoRemoveDir).map_err(errno)?;
                Ok(StaleLock::Removed)
            }
            Ok(_) => Ok(StaleLock::Replaced),
            Err(Errno::ENOENT) => Ok(StaleLock::Gone),
            Err(e) => Err(errno(e)),
        }
    }

    /// Whether `e`, a lock not taken, is one whose lock file kept changing
    /// as it was opened or locked (e.g. a stale one cleared meanwhile): no
    /// holder, though one to try again too (see
    /// [`held_by_another`](Self::held_by_another))
    pub fn kept_changing(e: &ConfigError) -> bool {
        matches!(e, ConfigError::IoError(io)
            if io.get_ref().is_some_and(|inner| inner.is::<KeptChanging>()))
    }

    /// Whether `e`, a lock never tried, is this process's own other uses of
    /// the list holding it throughout (e.g. one stalled on a hung mount):
    /// no other process, nor any holder of the lock file, is to blame
    pub fn queued_here(e: &ConfigError) -> bool {
        matches!(e, ConfigError::IoError(io)
            if io.get_ref().is_some_and(|inner| inner.is::<QueuedHere>()))
    }

    /// Whether `e`, a lock not taken, is one the list's place gives (a
    /// read-only mount, a directory this user cannot write, or others
    /// share, or that is not there, a filesystem without locks, or one full
    /// or over its quota, where issuing, which only reads, still can), never a
    /// lock file refused for what it is, nor one another process holds
    fn expected_lock_failure(e: &ConfigError) -> bool {
        // (a filesystem without locks, e.g. NFS without lockd: ENOLCK, or
        // EOPNOTSUPP, for its place too)
        matches!(e, ConfigError::IoError(io) if matches!(
            io.kind(),
            std::io::ErrorKind::ReadOnlyFilesystem
                | std::io::ErrorKind::PermissionDenied
                | std::io::ErrorKind::NotFound
                | std::io::ErrorKind::Unsupported
                | std::io::ErrorKind::StorageFull
        ) || matches!(io.raw_os_error(), Some(code) if code == libc::ENOLCK || is_quota(code)))
    }

    /// Load, change and save the list under an exclusive file lock, so
    /// concurrent writers (e.g. several web UI replicas) cannot lose an
    /// update
    pub fn update(path: &Path, change: impl FnOnce(&mut Self)) -> Result<Self> {
        Self::update_within(path, LOCK_TIMEOUT, change)
    }

    fn update_within(
        path: &Path,
        timeout: std::time::Duration,
        change: impl FnOnce(&mut Self),
    ) -> Result<Self> {
        // (a revocation, the security-critical write, waits the whole
        // `timeout` for another holder, never failing fast as issuing does)
        // (keyed before the notes are locked: a stat on a hung mount never
        // holds them, nor every issue waiting on them)
        let key = list_key(path);
        let (in_process, taken, capped) = Self::lock_in_tries(path, timeout, timeout * 3);
        match taken {
            Ok(lock) => {
                held_since()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&key);
                let mut list = Self::load(path)?;
                change(&mut list);
                list.save(path)?;
                drop(lock);
                drop(in_process);
                Ok(list)
            }
            Err(e) => {
                // (only a full wait timed out on a holder opens the window
                // (see `with_lock`), never one ended by the cap, whose last
                // try was a moment's, nor a lock file that kept changing,
                // e.g. a stale one cleared: no holder)
                if Self::held_by_another(&e) && !capped && !Self::kept_changing(&e) {
                    held_since()
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(key);
                }
                Err(e)
            }
        }
    }

    /// Takes `path`'s lock, waiting up to `wait` for another holder, in
    /// short tries, each in the process-wide lock, released between them,
    /// so no wait queues this process's other uses of the list. Only time
    /// spent trying counts, never time queued behind another use in this
    /// process for the process-wide lock, before or between tries; yet
    /// never past three times `wait` in all, however long the queue. Nor is
    /// the process-wide lock waited for past `queue_limit` (at least three
    /// times `wait`, and [`MIN_QUEUE_LIMIT`]) from the start: a use of the list stalled under it
    /// (e.g. a read on a hung mount) never hangs every other for good.
    /// Returns the process-wide lock, held from the last try on (none when
    /// it was never had), what that try gave (a holder or a lock file that
    /// kept changing told with the whole wait, never the last short try's)
    /// and whether the cap ended it.
    fn lock_in_tries(
        path: &Path,
        wait: std::time::Duration,
        queue_limit: std::time::Duration,
    ) -> (Option<TurnGuard<'static>>, Result<std::fs::File>, bool) {
        let mut left = wait;
        let started = std::time::Instant::now();
        let overall = started + wait * 3;
        let queue_deadline = started + queue_limit.max(wait * 3).max(MIN_QUEUE_LIMIT);
        let mut capped = false;
        // (a holder an earlier try met, and whether its lock kept changing)
        let mut met_holder: Option<bool> = None;
        // (this use's place in the process's queue, kept across its tries:
        // one waiting out another process's lock never falls behind uses
        // that came since)
        let mut ticket = None;
        // (a holder told: the whole wait named; or, past the cap, the time
        // given up after)
        let holder_error = |changing: bool, capped: bool| {
            let waited = if capped {
                format!(
                    "gave up after {:?} in all, queued behind this \
                     process's other uses of the list",
                    started.elapsed()
                )
            } else {
                format!("waited {wait:?}")
            };
            let what = if changing {
                format!("{KEPT_CHANGING} each time it was tried")
            } else {
                "is locked by another process".to_string()
            };
            let message = format!(
                "{} {what} ({waited})",
                RevocationList::lock_path_of(path).display()
            );
            let e = if changing {
                std::io::Error::new(std::io::ErrorKind::WouldBlock, KeptChanging(message))
            } else {
                std::io::Error::new(std::io::ErrorKind::WouldBlock, message)
            };
            ConfigError::IoError(e)
        };
        loop {
            let (in_process, taken_in) = in_process_lock_in_turn(queue_deadline, ticket);
            ticket = Some(taken_in);
            let Some(in_process) = in_process else {
                // (a holder met before: told as one, never as this queue)
                if let Some(changing) = met_holder {
                    return (None, Err(holder_error(changing, true)), true);
                }
                let e = std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    QueuedHere(format!(
                        "{} was never tried: this process was busy with its other \
                         uses of the list throughout (e.g. many issues at once, or a \
                         read slow on the list's mount); gave up after {:?}",
                        RevocationList::lock_path_of(path).display(),
                        started.elapsed()
                    )),
                );
                return (None, Err(ConfigError::IoError(e)), true);
            };
            if std::time::Instant::now() >= overall {
                left = std::time::Duration::ZERO;
                capped = true;
            }
            let tried = std::time::Instant::now();
            match Self::lock_within(path, std::time::Duration::from_millis(50).min(left)) {
                Err(e) if Self::held_by_another(&e) && !left.is_zero() => {
                    met_holder = Some(Self::kept_changing(&e));
                    drop(in_process);
                    // (the try's own time first, so the pause never runs past
                    // what is left: a short wait is one try and a last one,
                    // never two pauses' worth, even where sleeps overrun)
                    left = left.saturating_sub(tried.elapsed());
                    let paused = std::time::Instant::now();
                    std::thread::sleep(std::time::Duration::from_millis(50).min(left));
                    left = left.saturating_sub(paused.elapsed());
                }
                Err(e) if Self::held_by_another(&e) => {
                    let e = holder_error(Self::kept_changing(&e), capped);
                    return (Some(in_process), Err(e), capped);
                }
                taken => return (Some(in_process), taken, capped),
            }
        }
    }

    /// Notes in `held` what a try for `path`'s lock gave (`taken`): a
    /// holder kept it (true), so later tries only retry briefly; taken, or
    /// failed otherwise, never again; a lock file that kept changing (e.g. a
    /// stale one cleared: no holder) changes nothing
    fn note_attempt(
        held: &mut std::collections::HashSet<std::path::PathBuf>,
        path: &Path,
        taken: &Result<std::fs::File>,
    ) -> bool {
        match taken {
            Err(e) if Self::kept_changing(e) => false,
            Err(e) if Self::held_by_another(e) => {
                held.insert(path.to_path_buf());
                true
            }
            _ => {
                held.remove(path);
                false
            }
        }
    }

    /// [`lock_within`](Self::lock_within) the usual time
    #[cfg(test)]
    fn lock(path: &Path) -> Result<std::fs::File> {
        Self::lock_within(path, LOCK_TIMEOUT)
    }

    /// Take the exclusive lock (released when the returned file is dropped).
    ///
    /// The lock file is shared by the users that manage the list (root
    /// running `corevpn-server revoke` and the user that owns the list's
    /// directory, e.g. the web UI's): it gets the directory's owner and mode
    /// 0600, or 0660 when the directory is group-writable (its group can
    /// replace the lock anyway), so no other user, e.g. the VPN server's in
    /// the directory's group, can open it to hold the lock and block every
    /// revocation.
    /// Waits up to `timeout` for another holder.
    fn lock_within(path: &Path, timeout: std::time::Duration) -> Result<std::fs::File> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            // (none: the lock was removed while it was opened, e.g. a stale
            // one the upgrade cleared; opened again, as one replaced below)
            let Some(lock) = Self::lock_until(path, timeout, deadline)? else {
                if std::time::Instant::now() >= deadline {
                    // (contention, e.g. a stale lock cleared meanwhile: one to
                    // try again, as one another holds)
                    return Err(ConfigError::IoError(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        KeptChanging(format!(
                            "{} {KEPT_CHANGING} while it was opened (waited {:?})",
                            RevocationList::lock_path_of(path).display(),
                            timeout
                        )),
                    )));
                }
                // (paused, as for a held lock: never spinning on one a
                // peer keeps replacing)
                std::thread::sleep(pause_until(deadline));
                continue;
            };
            // (still the file at the lock's name: one removed or replaced
            // while this waited, e.g. a stale lock the upgrade cleared,
            // would let another process lock the new one at once)
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                let held = lock.metadata()?;
                let named = std::fs::symlink_metadata(RevocationList::lock_path_of(path));
                if !named.is_ok_and(|n| n.dev() == held.dev() && n.ino() == held.ino()) {
                    if std::time::Instant::now() >= deadline {
                        // (contention, e.g. a stale lock cleared meanwhile: one to
                        // try again, as one another holds)
                        return Err(ConfigError::IoError(std::io::Error::new(
                            std::io::ErrorKind::WouldBlock,
                            KeptChanging(format!(
                                "{} {KEPT_CHANGING} while it was locked (waited {:?})",
                                RevocationList::lock_path_of(path).display(),
                                timeout
                            )),
                        )));
                    }
                    drop(lock);
                    std::thread::sleep(pause_until(deadline));
                    continue;
                }
            }
            return Ok(lock);
        }
    }

    /// Root's refusal to write the first list (or lock) at `path`, in a
    /// directory others share: one for where the list is, not what its lock
    /// is, so a permission error, which issuing reads past quietly
    #[cfg(unix)]
    fn shared_dir_refusal(path: &Path) -> ConfigError {
        ConfigError::IoError(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "{} is in a directory others share (sticky, or root's and writable by \
                 all) and does not exist yet: whoever writes it (or its lock) first \
                 owns it there, so root does not; issue or revoke once from the web \
                 UI (or as its user, with COREVPN_REVOCATION_LIST set to the list the \
                 services use if their environment file cannot be read) first",
                path.display()
            ),
        ))
    }

    /// In a directory others share (see [`shared_dir`]) with no list yet,
    /// the first writer owns it (and its lock) for good: root (e.g.
    /// `corevpn-server revoke`) would shut the web UI out of it, so it
    /// leaves the first list to the web UI's user
    #[cfg(unix)]
    fn root_first_in_sticky(path: &Path, sticky: bool) -> Result<()> {
        let list = std::fs::symlink_metadata(path).ok().map(|m| m.file_type());
        Self::root_first_in_sticky_as(path, sticky, list, nix::unistd::geteuid().is_root())
    }

    /// See [`root_first_in_sticky`](Self::root_first_in_sticky): `list` what
    /// is at the list's name, if anything, `root` whether this is root. A
    /// list that is a link there is said to be one, never to be missing:
    /// root follows none in a directory others share
    #[cfg(unix)]
    fn root_first_in_sticky_as(
        path: &Path,
        sticky: bool,
        list: Option<std::fs::FileType>,
        root: bool,
    ) -> Result<()> {
        if !(sticky && root) || list.is_some_and(|t| t.is_file()) {
            return Ok(());
        }
        if list.is_some_and(|t| t.is_symlink()) {
            return Err(ConfigError::IoError(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{} is a symbolic link, in a directory others share (sticky, or \
                     root's and writable by all), which root never follows there: name \
                     the list where it really is (e.g. COREVPN_REVOCATION_LIST)",
                    path.display()
                ),
            )));
        }
        Err(Self::shared_dir_refusal(path))
    }

    fn lock_until(
        path: &Path,
        timeout: std::time::Duration,
        deadline: std::time::Instant,
    ) -> Result<Option<std::fs::File>> {
        let lock_path = RevocationList::lock_path_of(path);
        let mut create = std::fs::OpenOptions::new();
        create.write(true).create_new(true);
        // (private from the start: one others could open before its mode
        // is set below would let them hold it, e.g. the VPN server's user
        // in the directory's group, and block every revocation)
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            create.mode(0o600);
        }
        let lock = match create.open(&lock_path) {
            Ok(created) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    let dir = lock_path
                        .parent()
                        .filter(|d| !d.as_os_str().is_empty())
                        .unwrap_or(Path::new("."));
                    // (the directory's owner manages the list; in one
                    // others share (see shared_dir), where it may be
                    // anyone's, the list's owner does)
                    let meta = std::fs::metadata(dir).ok();
                    let sticky = meta.as_ref().is_some_and(|d| shared_dir(d.mode(), d.uid()));
                    let list = std::fs::symlink_metadata(path)
                        .ok()
                        .filter(|l| l.file_type().is_file());
                    if let Err(e) = Self::root_first_in_sticky(path, sticky) {
                        drop(created);
                        let _ = std::fs::remove_file(&lock_path);
                        return Err(e);
                    }
                    let owner = if sticky { list } else { meta };
                    if let Some(owner) = owner {
                        // Only root can give it away; otherwise it is ours
                        let _ = std::os::unix::fs::fchown(
                            &created,
                            Some(owner.uid()),
                            Some(owner.gid()),
                        );
                    }
                }
                created
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // (a lock the web UI left, issuing, with no list beside it
                // yet: root still writes no first list)
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    let dir = lock_path
                        .parent()
                        .filter(|d| !d.as_os_str().is_empty())
                        .unwrap_or(Path::new("."));
                    let sticky =
                        std::fs::metadata(dir).is_ok_and(|d| shared_dir(d.mode(), d.uid()));
                    Self::root_first_in_sticky(path, sticky)?;
                }
                // (one holding data is no lock, e.g. another list named as
                // it: refused as such before it is opened, never as a lock
                // this user cannot open, which the admin is told to remove)
                if std::fs::symlink_metadata(&lock_path).is_ok_and(|m| m.is_file() && m.len() > 0) {
                    return Err(Self::not_a_lock(&lock_path, path));
                }
                let mut options = std::fs::OpenOptions::new();
                options.write(true);
                // Never through a symlink: root (e.g. `corevpn-server revoke`)
                // would lock and chmod whatever a planted link points to.
                // Non-blocking, so a planted FIFO cannot hang the open (the
                // flag does not affect flock on the regular file it must be)
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
                }
                match options.open(&lock_path) {
                    Ok(lock) => lock,
                    // (removed since create_new found it)
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(Self::lock_open_error(&lock_path, e)),
                }
            }
            // (none there to make: the directory's, never a lock file's)
            Err(e) => return Err(e.into()),
        };
        if !lock.metadata()?.file_type().is_file() {
            return Err(Self::bad_lock(format!(
                "{} is not a regular file: remove it, and it is made afresh",
                lock_path.display()
            )));
        }
        // (a lock is always empty: one holding data is something else, e.g.
        // another list named as this one's lock, never re-moded or re-owned)
        if lock.metadata()?.len() > 0 {
            return Err(Self::not_a_lock(&lock_path, path));
        }
        // (one name only: root chmods and chowns it below, never another
        // file a hard link planted at the lock's name leads to)
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            // (none: removed since it was opened)
            let links = lock.metadata()?.nlink();
            if links == 0 {
                return Ok(None);
            }
            if links != 1 {
                return Err(Self::bad_lock(format!(
                    "{} has other names (hard links): remove it, and it is made afresh",
                    lock_path.display()
                )));
            }
        }
        #[cfg(unix)]
        {
            // Group-shared, never world-accessible (also tightens a lock
            // file an earlier version created world-writable; only its
            // owner or root can, which is fine)
            use std::os::unix::fs::PermissionsExt as _;
            let dir = lock_path
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let group = std::fs::metadata(dir)
                .map(|m| m.permissions().mode() & 0o020 != 0)
                .unwrap_or(false);
            let mode = if group { 0o660 } else { 0o600 };
            let _ = lock.set_permissions(std::fs::Permissions::from_mode(mode));
            // (an existing lock another user owns, e.g. the VPN server's from
            // an older install whose web UI ran as it, goes to the
            // directory's owner, so that user can no longer hold it; only
            // root can, and only a file with no other name, never a link
            // to another file planted here)
            use std::os::unix::fs::MetadataExt as _;
            // (not in a sticky directory, where only the lock's owner could
            // open it again: there it keeps its owner, as the list does)
            if let (Ok(now), Ok(owner)) = (lock.metadata(), std::fs::metadata(dir)) {
                if lock_takes_dir_owner(
                    (now.uid(), now.gid()),
                    (owner.uid(), owner.gid()),
                    owner.mode(),
                ) {
                    let _ = std::os::unix::fs::fchown(&lock, Some(owner.uid()), Some(owner.gid()));
                }
            }
        }
        // Bounded wait: a stuck holder (e.g. a stale NFS lock) must not hang
        // every config download and revocation forever
        loop {
            match fs4::FileExt::try_lock(&lock) {
                Ok(()) => return Ok(Some(lock)),
                Err(fs4::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(pause_until(deadline));
                }
                Err(fs4::TryLockError::WouldBlock) => {
                    // (held by another, e.g. a long revoke: issuing waits
                    // for it, then refuses, see with_lock)
                    return Err(ConfigError::IoError(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        format!(
                            "{} is locked by another process (waited {:?})",
                            lock_path.display(),
                            timeout
                        ),
                    )));
                }
                Err(fs4::TryLockError::Error(e)) => return Err(e.into()),
            }
        }
    }

    /// Save the list atomically and durably (write and fsync a uniquely
    /// named temporary file, rename it over the list, fsync the directory)
    pub fn save(&self, path: &Path) -> Result<()> {
        use std::io::Write as _;

        let text = serde_json::to_string_pretty(self)
            .map_err(|e| ConfigError::SerializationError(e.to_string()))?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = path.with_extension(format!("json.{}.{nanos}.tmp", std::process::id()));
        // A new file, never through a symlink planted at its name (root
        // would truncate, chmod and chown the link's target)
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        let written = options.open(&tmp).and_then(|mut file| {
            #[cfg(unix)]
            share_like_existing(&file, path)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()
        });
        if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, path)) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        // Make the rename itself durable (directories can't be opened for
        // syncing on Windows; the rename is atomic there regardless). The
        // list is already updated at this point, and some network
        // filesystems reject directory fsync, so a failure is only logged.
        #[cfg(unix)]
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            if let Err(e) = std::fs::File::open(dir).and_then(|d| d.sync_all()) {
                tracing::warn!(
                    "{} updated, but syncing its directory failed: {e}",
                    path.display()
                );
            }
        }
        Ok(())
    }

    /// The list with one entry per name (the highest generation), as the
    /// tools write it: a hand-edited or hand-merged file may repeat a name
    fn collapsed(self) -> Self {
        let mut list = Self::default();
        list.merge(&self);
        list
    }

    /// The generation a certificate issued to `name` now gets (above every
    /// entry for the name)
    pub fn current_generation(&self, name: &str) -> u64 {
        self.revoked
            .iter()
            .filter(|r| r.name == name)
            .map(|r| r.revoked_through_generation.saturating_add(1))
            .max()
            .unwrap_or(0)
    }

    /// Revoke every certificate issued to `name` so far
    pub fn revoke(&mut self, name: &str) {
        let generation = self.current_generation(name);
        match self.revoked.iter_mut().find(|r| r.name == name) {
            Some(entry) => entry.revoked_through_generation = generation,
            None => self.revoked.push(RevokedClient {
                name: name.to_string(),
                revoked_through_generation: generation,
            }),
        }
    }

    /// Add every revocation in `other`, keeping the later generation where
    /// both revoke a name. Nothing is ever un-revoked: the tools only add
    /// to the list, so a list lacking an entry (e.g. recreated after the
    /// file was lost) must not lift that revocation.
    pub fn merge(&mut self, other: &Self) {
        // By name, so merging large lists stays linear
        let mut positions: std::collections::HashMap<String, usize> = self
            .revoked
            .iter()
            .enumerate()
            .map(|(i, r)| (r.name.clone(), i))
            .collect();
        for entry in &other.revoked {
            match positions.get(&entry.name) {
                Some(&i) => {
                    let existing = &mut self.revoked[i];
                    existing.revoked_through_generation = existing
                        .revoked_through_generation
                        .max(entry.revoked_through_generation);
                }
                None => {
                    positions.insert(entry.name.clone(), self.revoked.len());
                    self.revoked.push(entry.clone());
                }
            }
        }
    }

    /// Whether a certificate for `name` issued in `generation` is revoked
    pub fn is_revoked(&self, name: &str, generation: u64) -> bool {
        self.revoked
            .iter()
            .any(|r| r.name == name && generation <= r.revoked_through_generation)
    }
}

/// Give a new copy of the list its directory's owner (who manages the
/// list; the owner of the list it replaces where the directory's cannot be
/// read) and a mode every reader can use (see [`list_owner`]). In a sticky
/// directory, where only a file's owner may replace it, or root's, the old
/// list's owner is kept.
///
/// The list is managed by root (`corevpn-server revoke`) and the service
/// user alike; without this, a file written by root under a restrictive
/// umask (027, 077) would be unreadable by the service, which would then
/// keep enforcing a stale list and fail to start.
#[cfg(unix)]
fn share_like_existing(file: &std::fs::File, path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let existing = std::fs::metadata(path).ok();
    let mode = existing
        .as_ref()
        // Readable by all, writable by the owner only (an existing file's
        // group/world write bits are not carried over)
        .map_or(0o644, |m| (m.mode() & 0o755) | 0o444);
    file.set_permissions(std::fs::Permissions::from_mode(mode))?;

    // (the directory's owner, the user that manages the list, before the
    // old file's: a list an older install's other user wrote moves to it;
    // not in a sticky directory, where only the file's owner can replace
    // it: there the old file's owner keeps it)
    let dir = path
        .parent()
        .map(|d| {
            if d.as_os_str().is_empty() {
                Path::new(".")
            } else {
                d
            }
        })
        .and_then(|d| std::fs::metadata(d).ok());
    let owner = list_owner(
        dir.as_ref().map(|d| (d.uid(), d.gid(), d.mode())),
        existing.as_ref().map(|m| (m.uid(), m.gid())),
    );
    if let Some((uid, gid)) = owner {
        // Only root can give a file away; for anyone else this is a no-op
        // (the file is already theirs) or not permitted, which is fine.
        let _ = std::os::unix::fs::fchown(file, Some(uid), Some(gid));
    }
    Ok(())
}

/// The owner (uid, gid) a new copy of a list takes, from its directory's
/// (uid, gid, mode) and the old list's: the directory's, unless that is
/// one others share (sticky, or root's and writable by all), where the old
/// list's is kept and a new list stays its creator's, or root's, where the
/// old list's is kept too, as its lock's is (see
/// [`lock_takes_dir_owner`]): never the web UI's list made root's
#[cfg(unix)]
fn list_owner(dir: Option<(u32, u32, u32)>, existing: Option<(u32, u32)>) -> Option<(u32, u32)> {
    match dir {
        Some((uid, _, mode)) if shared_dir(mode, uid) => existing,
        Some((0, gid, _)) => existing.or(Some((0, gid))),
        Some((uid, gid, _)) => Some((uid, gid)),
        None => existing,
    }
}

/// Whether `code`, an OS error, is a disk quota exceeded (EDQUOT, where
/// the platform has it)
fn is_quota(code: i32) -> bool {
    #[cfg(unix)]
    {
        code == libc::EDQUOT
    }
    #[cfg(not(unix))]
    {
        let _ = code;
        false
    }
}

/// What a lock file's error says when it kept changing as it was opened or
/// locked (contention, e.g. a stale lock cleared), never a holder
const KEPT_CHANGING: &str = "kept changing";

/// Whether `dir`, a link, is one only root could have put there: root's,
/// in a directory root owns that no one else can write (a link there is
/// followed as the directory it names)
#[cfg(unix)]
fn root_placed_link(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let parent = dir
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    match (std::fs::symlink_metadata(dir), std::fs::metadata(parent)) {
        (Ok(link), Ok(above)) => link_placed_by_root(
            link.file_type().is_symlink(),
            link.uid(),
            above.uid(),
            above.mode(),
        ),
        _ => false,
    }
}

/// See [`root_placed_link`]: a link `is_link` owned by `link_uid`, in a
/// directory owned by `parent_uid` with `parent_mode`
#[cfg(unix)]
fn link_placed_by_root(is_link: bool, link_uid: u32, parent_uid: u32, parent_mode: u32) -> bool {
    is_link && link_uid == 0 && parent_uid == 0 && parent_mode & 0o022 == 0
}

/// A retry's pause: 50ms, never past `deadline`, so a short wait is never
/// overrun by a whole pause
fn pause_until(deadline: std::time::Instant) -> std::time::Duration {
    std::time::Duration::from_millis(50)
        .min(deadline.saturating_duration_since(std::time::Instant::now()))
}

/// What [`RevocationList::clear_stale_lock`] did
#[derive(Debug, PartialEq, Eq)]
pub enum StaleLock {
    /// Taken and removed
    Removed,
    /// Held by another process: left
    Held,
    /// Not there (removed meanwhile): nothing to do
    Gone,
    /// Another file put at its name while it was looked at (e.g. a lock
    /// made by a process using the list now): left
    Replaced,
}

/// A lock never tried, this process's other uses of the list holding it
/// throughout (see [`RevocationList::queued_here`]): told by its type
#[derive(Debug)]
pub struct QueuedHere(pub String);

impl std::fmt::Display for QueuedHere {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for QueuedHere {}

/// A list's lock file refused for what it is (see
/// [`RevocationList::lock_is_bad`]): told by its type
#[derive(Debug)]
pub struct BadLock(pub String);

impl std::fmt::Display for BadLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BadLock {}

/// A list's lock file that holds data, so is no lock (see
/// [`RevocationList::lock_holds_data`]): told by its type
#[derive(Debug)]
pub struct NotALock(pub String);

impl std::fmt::Display for NotALock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NotALock {}

/// A lock file there that this user was denied opening (see
/// [`RevocationList::lock_denied`])
#[derive(Debug)]
pub struct LockDenied(pub String);

impl std::fmt::Display for LockDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LockDenied {}

/// The lock files issuing read past, unable to open them, already warned
/// of in this process (once each: never a warning per config issued)
fn denied_warned() -> &'static std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>> {
    static WARNED: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>>,
    > = std::sync::OnceLock::new();
    WARNED.get_or_init(Default::default)
}

/// A lock file that kept changing as it was opened or locked (see
/// [`RevocationList::kept_changing`]): told by its type, never by its text,
/// which names the list's path
#[derive(Debug)]
pub struct KeptChanging(pub String);

impl std::fmt::Display for KeptChanging {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for KeptChanging {}

/// `path` as the process-wide notes key it: its directory resolved (links
/// followed, `.` and `..` taken), so every spelling of one list is one
/// entry; as written, made absolute, when its directory cannot be resolved
fn list_key(path: &Path) -> std::path::PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    match (absolute.parent(), absolute.file_name()) {
        (Some(dir), Some(name)) => dir
            .canonicalize()
            .map(|dir| dir.join(name))
            .unwrap_or(absolute),
        _ => absolute,
    }
}

/// The lists whose lock a full wait timed out on, another process holding
/// it, and that has not been taken since (see [`RevocationList::with_lock`]),
/// by [`list_key`]
fn held_since() -> &'static std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>> {
    static HELD: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>>,
    > = std::sync::OnceLock::new();
    HELD.get_or_init(Default::default)
}

/// Serializes list updates within this process. The file lock alone does
/// not: on NFS, Linux emulates flock() with fcntl locks, which belong to the
/// whole process, so two threads (e.g. two web UI requests) would both get
/// it. One lock for every list is enough: its uses are short, and one that
/// stalls (see [`in_process_lock_in_turn`]) never holds the others for good.
static IN_PROCESS: TurnLock = TurnLock::new();

/// A lock taken in the order its waiters came, each release waking only
/// the waiter now first (each waits on its own condition, so a release
/// never wakes the whole queue): no use is starved by others taking it as
/// it comes free. (A use that lets
/// it go between tries, e.g. waiting out another process's file lock,
/// keeps its ticket, see [`TurnLock::lock_in_turn`]: it comes back to its
/// own place, ahead of those that came since)
struct TurnLock {
    state: std::sync::Mutex<TurnState>,
}

/// A [`TurnLock`]'s waiters (by ticket, in order: the first next, each
/// with the condition it waits on), its next ticket, and whether it is
/// held
struct TurnState {
    queue: std::collections::VecDeque<(u64, std::sync::Arc<std::sync::Condvar>)>,
    next: u64,
    held: bool,
}

impl TurnState {
    /// Wakes the waiter now first, if any and the lock is free (the one
    /// whose turn it may be; no other could take it)
    fn wake_front(&self) {
        if !self.held {
            if let Some((_, turn)) = self.queue.front() {
                turn.notify_one();
            }
        }
    }
}

/// A held [`TurnLock`], released when dropped (a panic too)
#[must_use]
struct TurnGuard<'a> {
    lock: &'a TurnLock,
}

impl TurnLock {
    const fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(TurnState {
                queue: std::collections::VecDeque::new(),
                next: 0,
                held: false,
            }),
        }
    }

    /// Its state, whatever a panic left it as (each waiter changes only its
    /// own place, and the guard's drop the held flag)
    fn state(&self) -> std::sync::MutexGuard<'_, TurnState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The lock, in this caller's turn, or none if its turn has not come,
    /// or the lock is still held, at `deadline` (its place then given up)
    #[cfg(test)]
    fn lock_until(&self, deadline: std::time::Instant) -> Option<TurnGuard<'_>> {
        self.lock_in_turn(deadline, None).0
    }

    /// [`TurnLock::lock_until`], in the turn of `ticket`, one this caller
    /// took before (e.g. a try that let the lock go): its place, ahead of
    /// every ticket taken since; none, a new one, at the back. The ticket
    /// it waited with is returned, to come back with.
    fn lock_in_turn(
        &self,
        deadline: std::time::Instant,
        ticket: Option<u64>,
    ) -> (Option<TurnGuard<'_>>, u64) {
        let mut state = self.state();
        let ticket = ticket.unwrap_or_else(|| {
            let ticket = state.next;
            state.next += 1;
            ticket
        });
        let turn = std::sync::Arc::new(std::sync::Condvar::new());
        let place = state.queue.partition_point(|(t, _)| *t < ticket);
        state.queue.insert(place, (ticket, turn.clone()));
        // (no one else woken: a waiter it went ahead of could not take the
        // lock anyway; this one looks for itself below)
        loop {
            if !state.held && state.queue.front().is_some_and(|(t, _)| *t == ticket) {
                state.queue.pop_front();
                state.held = true;
                return (Some(TurnGuard { lock: self }), ticket);
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                state.queue.retain(|(t, _)| *t != ticket);
                // (the one now first may take it, never held up by this one)
                state.wake_front();
                return (None, ticket);
            }
            state = turn
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }
}

impl Drop for TurnGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.lock.state();
        state.held = false;
        state.wake_front();
    }
}

/// The process-wide lock (see [`IN_PROCESS`]), waited for in turn as long
/// as it takes
#[cfg(test)]
fn in_process_lock() -> TurnGuard<'static> {
    IN_PROCESS
        .lock_until(std::time::Instant::now() + std::time::Duration::from_secs(3600))
        .expect("the process-wide lock within an hour")
}

/// The process-wide lock (see [`IN_PROCESS`]), taken in the turn of
/// `ticket` (see [`TurnLock::lock_in_turn`]), or none if that turn has not
/// come, or the lock is still held, at `deadline`
fn in_process_lock_in_turn(
    deadline: std::time::Instant,
    ticket: Option<u64>,
) -> (Option<TurnGuard<'static>>, u64) {
    IN_PROCESS.lock_in_turn(deadline, ticket)
}

/// Whether a directory with `mode`, owned by `uid`, is one others share,
/// where a file root makes would shut them out: sticky (only a file's
/// owner may replace it), or root's and writable by all (another user
/// writes it only through those bits, and opens no file of root's). There
/// a lock or list takes the list's owner, never the directory's.
#[cfg(unix)]
fn shared_dir(mode: u32, uid: u32) -> bool {
    mode & 0o1000 != 0 || (uid == 0 && mode & 0o002 != 0)
}

/// Whether a revocation lock owned by `lock` (uid, gid) goes to its
/// directory's owner `dir` (uid, gid; `dir_mode` its mode): not in a
/// sticky directory, where only the lock's owner could open it again, and
/// never to root, whose directory the lock's own user may write only
/// through its other bits (e.g. a 0777 shared volume): there it keeps
/// that user
#[cfg(unix)]
fn lock_takes_dir_owner(lock: (u32, u32), dir: (u32, u32), dir_mode: u32) -> bool {
    dir_mode & 0o1000 == 0 && dir.0 != 0 && lock != dir
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(unix)]
    fn a_lock_holding_data_is_another_list_never_taken() {
        use super::RevocationList;
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("foo.json");
        let other = dir.path().join("foo.json.lock");
        std::fs::write(&other, b"{\"revoked\":[]}").unwrap();
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = RevocationList::lock(&list).unwrap_err();
        assert!(err.to_string().contains("holds data"), "{err}");
        assert!(RevocationList::lock_holds_data(&err), "{err}");
        // (left as it was)
        assert_eq!(std::fs::read(&other).unwrap(), b"{\"revoked\":[]}");
        let mode = std::fs::metadata(&other).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644);
    }

    #[test]
    #[cfg(unix)]
    fn a_stale_lock_is_removed_only_when_free_empty_and_its_own() {
        use super::{RevocationList, StaleLock};
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("revoked-clients.json.lock");
        // (free: removed)
        std::fs::write(&lock, b"").unwrap();
        assert_eq!(
            RevocationList::clear_stale_lock(&lock).unwrap(),
            StaleLock::Removed
        );
        assert!(!lock.exists());
        // (none: nothing to do)
        assert_eq!(
            RevocationList::clear_stale_lock(&lock).unwrap(),
            StaleLock::Gone
        );
        // (held by another: left)
        std::fs::write(&lock, b"").unwrap();
        let held = std::fs::File::open(&lock).unwrap();
        fs4::FileExt::try_lock(&held).unwrap();
        assert_eq!(
            RevocationList::clear_stale_lock(&lock).unwrap(),
            StaleLock::Held
        );
        assert!(lock.exists());
        drop(held);
        // (holding data, e.g. a list named as a lock: left)
        std::fs::write(&lock, b"{}").unwrap();
        assert!(RevocationList::clear_stale_lock(&lock).is_err());
        assert_eq!(std::fs::read(&lock).unwrap(), b"{}");
        // (a link, never followed: left, and its target too)
        let target = dir.path().join("target");
        std::fs::write(&target, b"").unwrap();
        let link = dir.path().join("other.json.lock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(RevocationList::clear_stale_lock(&link).is_err());
        assert!(link.symlink_metadata().is_ok() && target.exists());
        // (another name, a hard link: left)
        let hard = dir.path().join("hard.json.lock");
        std::fs::hard_link(&target, &hard).unwrap();
        assert!(RevocationList::clear_stale_lock(&hard).is_err());
        assert!(hard.exists());
        // (in a directory that is a link, e.g. one a user who can write the
        // directory above put there: never followed, and its lock left)
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::write(elsewhere.path().join("x.json.lock"), b"").unwrap();
        let linked = dir.path().join("inst");
        std::os::unix::fs::symlink(elsewhere.path(), &linked).unwrap();
        assert!(RevocationList::clear_stale_lock(&linked.join("x.json.lock")).is_err());
        assert!(elsewhere.path().join("x.json.lock").exists());
        // (a FIFO: never blocking, left)
        let fifo = dir.path().join("fifo.json.lock");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        assert!(RevocationList::clear_stale_lock(&fifo).is_err());
        assert!(fifo.symlink_metadata().is_ok());
    }

    #[test]
    #[cfg(unix)]
    fn only_a_link_root_alone_could_place_is_followed() {
        use super::link_placed_by_root as placed;
        assert!(placed(true, 0, 0, 0o755));
        // (another's link, or in a directory another owns or can write)
        assert!(!placed(true, 1000, 0, 0o755));
        assert!(!placed(true, 0, 1000, 0o755));
        assert!(!placed(true, 0, 0, 0o775));
        assert!(!placed(true, 0, 0, 0o1777));
        // (no link at all)
        assert!(!placed(false, 0, 0, 0o755));
    }

    #[test]
    #[cfg(unix)]
    fn a_lock_holding_data_this_user_cannot_open_is_still_no_lock() {
        use super::RevocationList;
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let list = dir.path().join("foo.json");
        let other = dir.path().join("foo.json.lock");
        std::fs::write(&other, b"{\"revoked\":[]}").unwrap();
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o444)).unwrap();
        let err = RevocationList::lock(&list).unwrap_err();
        assert!(RevocationList::lock_holds_data(&err), "{err}");
        assert!(!RevocationList::lock_denied(&err), "{err}");
    }

    #[test]
    #[cfg(unix)]
    fn a_lock_refused_for_what_it_is_is_told_by_its_type() {
        use super::RevocationList;
        let dir = tempfile::tempdir().unwrap();
        // (a link, never followed)
        let list = dir.path().join("a.json");
        std::fs::write(dir.path().join("target"), b"").unwrap();
        std::os::unix::fs::symlink(dir.path().join("target"), dir.path().join("a.json.lock"))
            .unwrap();
        let err = RevocationList::lock(&list).unwrap_err();
        assert!(RevocationList::lock_is_bad(&err), "{err}");
        assert!(err.to_string().contains("remove it"), "{err}");
        // (another name)
        let list = dir.path().join("b.json");
        std::fs::write(dir.path().join("b.json.lock"), b"").unwrap();
        std::fs::hard_link(dir.path().join("b.json.lock"), dir.path().join("other")).unwrap();
        let err = RevocationList::lock(&list).unwrap_err();
        assert!(RevocationList::lock_is_bad(&err), "{err}");
        // (no regular file: a directory)
        let list = dir.path().join("c.json");
        std::fs::create_dir(dir.path().join("c.json.lock")).unwrap();
        let err = RevocationList::lock(&list).unwrap_err();
        assert!(RevocationList::lock_is_bad(&err), "{err}");
    }

    #[test]
    #[cfg(unix)]
    fn a_linked_list_in_a_shared_directory_is_said_to_be_a_link() {
        use super::RevocationList;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("list.json");
        std::fs::write(&file, b"{}").unwrap();
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let kind = |p: &std::path::Path| std::fs::symlink_metadata(p).ok().map(|m| m.file_type());
        let as_root =
            |p: &std::path::Path| RevocationList::root_first_in_sticky_as(p, true, kind(p), true);
        // (a list there: fine; a link: said so; none: the first-writer rule)
        assert!(as_root(&file).is_ok());
        let err = as_root(&link).unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        let err = as_root(&dir.path().join("none.json")).unwrap_err();
        assert!(err.to_string().contains("does not exist yet"), "{err}");
        // (not root, or no shared directory: never refused)
        assert!(RevocationList::root_first_in_sticky_as(&link, true, kind(&link), false).is_ok());
        assert!(RevocationList::root_first_in_sticky_as(&link, false, kind(&link), true).is_ok());
    }

    #[test]
    fn a_stalled_use_never_holds_this_processs_others_for_good() {
        let _serial = timing_serial();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        // (a use of a list stalled under the process-wide lock, e.g. a read
        // on a hung mount, until told to stop)
        let (ready, go) = std::sync::mpsc::channel();
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let stalled = std::thread::spawn(move || {
            let in_process = in_process_lock();
            ready.send(()).unwrap();
            let _ = stopped.recv();
            drop(in_process);
        });
        go.recv().unwrap();
        let wait = std::time::Duration::from_millis(100);
        let asked = std::time::Instant::now();
        let issued = RevocationList::with_lock_within(&path, wait, |_| Ok(()));
        let issued_in = asked.elapsed();
        let asked = std::time::Instant::now();
        let revoked = RevocationList::update_within(&path, wait, |list| list.revoke("alice"));
        let revoked_in = asked.elapsed();
        stop.send(()).unwrap();
        stalled.join().unwrap();
        // (both given up, told as queued behind this process, never as
        // another holding the lock, in bounded time)
        for (e, took) in [
            (issued.unwrap_err(), issued_in),
            (revoked.unwrap_err(), revoked_in),
        ] {
            assert!(RevocationList::queued_here(&e), "{e}");
            assert!(!RevocationList::held_by_another(&e), "{e}");
            assert!(!RevocationList::expected_lock_failure(&e), "{e}");
            assert!(e.to_string().contains("busy with its other uses"), "{e}");
            assert!(took < MIN_QUEUE_LIMIT * 2, "{took:?}");
        }
        // (no holder met: no window noted)
        assert!(
            !held_since()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&list_key(&path))
        );
    }

    #[test]
    fn a_waiter_coming_back_keeps_its_place() {
        use std::time::{Duration, Instant};
        let lock: &'static TurnLock = Box::leak(Box::new(TurnLock::new()));
        let queued = |ticket: u64| lock.state().queue.iter().any(|(t, _)| *t == ticket);
        let held = lock
            .lock_until(Instant::now() + Duration::from_secs(10))
            .unwrap();
        // (one queued, its turn not come, gives up its place for now, e.g.
        // to wait out another process's file lock)
        let (none, early) = lock.lock_in_turn(Instant::now() + Duration::from_millis(50), None);
        assert!(none.is_none());
        let (order_tx, order) = std::sync::mpsc::channel();
        // (one that came since)
        let later = {
            let order_tx = order_tx.clone();
            std::thread::spawn(move || {
                let (guard, ticket) =
                    lock.lock_in_turn(Instant::now() + Duration::from_secs(10), None);
                order_tx.send(ticket).unwrap();
                drop(guard);
            })
        };
        // (waited for within a bound: a lock that never queues one fails
        // the test, never hangs it)
        let until = |what: &str, done: &dyn Fn() -> bool| {
            let give_up = Instant::now() + Duration::from_secs(10);
            while !done() {
                assert!(Instant::now() < give_up, "{what} never queued");
                std::thread::yield_now();
            }
        };
        until("the later one", &|| !lock.state().queue.is_empty());
        // (the first, back with its ticket: ahead of the one that came since)
        let back = std::thread::spawn(move || {
            let (guard, ticket) =
                lock.lock_in_turn(Instant::now() + Duration::from_secs(10), Some(early));
            order_tx.send(ticket).unwrap();
            drop(guard);
        });
        until("the first, back with its ticket", &|| queued(early));
        drop(held);
        back.join().unwrap();
        later.join().unwrap();
        let first = order.recv().unwrap();
        let second = order.recv().unwrap();
        assert_eq!(first, early);
        assert!(second > early);
    }

    #[test]
    fn this_processs_waiters_take_the_lock_in_turn() {
        use std::time::{Duration, Instant};
        let lock = TurnLock::new();
        let soon = || Instant::now() + Duration::from_millis(50);
        // (a waiter ahead in the queue, the lock itself free: one that came
        // later waits its turn, never taking it first)
        let ahead = {
            let mut state = lock.state();
            let ticket = state.next;
            state.next += 1;
            state.queue.push_back((ticket, std::sync::Arc::default()));
            ticket
        };
        assert!(
            lock.lock_until(soon()).is_none(),
            "a later waiter took the lock before its turn"
        );
        // (its place given up as it timed out: only the one ahead is left)
        assert_eq!(
            lock.state()
                .queue
                .iter()
                .map(|(t, _)| *t)
                .collect::<Vec<_>>(),
            [ahead]
        );
        // (the one ahead gone: the next is served, and leaves the queue)
        lock.state().queue.clear();
        let held = lock.lock_until(soon()).unwrap();
        assert!(lock.state().queue.is_empty());
        // (the lock held: a waiter at the front still waits for it)
        assert!(lock.lock_until(soon()).is_none());
        assert!(lock.state().queue.is_empty());
        // (released: the next waiter woken at once, never polling)
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                let asked = Instant::now();
                let guard = lock.lock_until(Instant::now() + Duration::from_secs(10));
                (guard.is_some(), asked.elapsed())
            });
            while lock.state().queue.is_empty() {
                std::thread::yield_now();
            }
            std::thread::sleep(Duration::from_millis(100));
            drop(held);
            let (taken, waited) = waiter.join().unwrap();
            assert!(taken);
            assert!(waited < Duration::from_secs(5), "{waited:?}");
        });
        // (a panic while holding it releases it)
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = lock.lock_until(soon()).unwrap();
            panic!("while holding it");
        }));
        assert!(lock.lock_until(soon()).is_some());
    }

    #[test]
    fn a_release_wakes_the_waiter_first_in_the_queue() {
        use std::time::{Duration, Instant};
        let lock = TurnLock::new();
        let held = lock
            .lock_until(Instant::now() + Duration::from_secs(1))
            .unwrap();
        let queued = || lock.state().queue.len();
        std::thread::scope(|scope| {
            // (two waiters, the first in the queue and one behind it)
            let wait = || {
                let asked = Instant::now();
                let guard = lock.lock_until(Instant::now() + Duration::from_secs(10));
                let waited = asked.elapsed();
                // (held a moment, so the one behind waits on it in turn)
                std::thread::sleep(Duration::from_millis(50));
                drop(guard);
                waited
            };
            let first = scope.spawn(wait);
            while queued() < 1 {
                std::thread::yield_now();
            }
            let second = scope.spawn(wait);
            while queued() < 2 {
                std::thread::yield_now();
            }
            // (released: the first woken at once, never left to its
            // deadline while the one behind it is woken instead)
            drop(held);
            let first = first.join().unwrap();
            let second = second.join().unwrap();
            assert!(first < Duration::from_secs(5), "first waited {first:?}");
            assert!(second < Duration::from_secs(5), "second waited {second:?}");
        });
    }

    #[test]
    fn a_short_wait_is_never_given_up_for_a_busy_moment_here() {
        let _serial = timing_serial();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        // (this process busy for a second, far past three times the wait,
        // yet well within the least queue bound)
        let (ready, go) = std::sync::mpsc::channel();
        let busy = std::thread::spawn(move || {
            let in_process = in_process_lock();
            ready.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_secs(1));
            drop(in_process);
        });
        go.recv().unwrap();
        let revoked =
            RevocationList::update_within(&path, std::time::Duration::from_millis(100), |list| {
                list.revoke("alice")
            });
        busy.join().unwrap();
        assert!(revoked.is_ok(), "{:?}", revoked.err());
    }

    #[test]
    fn a_holder_met_before_the_queue_stalled_is_told_as_one() {
        let _serial = timing_serial();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        // (another holder of the lock file throughout)
        let _held = RevocationList::lock(&path).unwrap();
        // (and, after the first try, a use here stalled under the
        // process-wide lock until told to stop)
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let stalled = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(30));
            let in_process = in_process_lock();
            let _ = stopped.recv();
            drop(in_process);
        });
        let e =
            RevocationList::update_within(&path, std::time::Duration::from_millis(100), |list| {
                list.revoke("alice")
            })
            .unwrap_err();
        stop.send(()).unwrap();
        stalled.join().unwrap();
        assert!(RevocationList::held_by_another(&e), "{e}");
        assert!(!RevocationList::queued_here(&e), "{e}");
        assert!(e.to_string().contains("locked by another process"), "{e}");
    }

    #[test]
    #[cfg(unix)]
    fn every_spelling_of_a_list_is_one_note() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let plain = dir.path().join("revoked-clients.json");
        let dotted = dir
            .path()
            .join("sub")
            .join("..")
            .join(".")
            .join("revoked-clients.json");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        let linked = link.join("revoked-clients.json");
        assert_eq!(list_key(&plain), list_key(&dotted));
        assert_eq!(list_key(&plain), list_key(&linked));
        // (a directory not there: as written, absolute)
        let missing = dir.path().join("none").join("revoked-clients.json");
        assert_eq!(list_key(&missing), missing);
        assert_ne!(list_key(&plain), list_key(&dir.path().join("other.json")));
    }

    #[test]
    fn a_retrys_pause_never_runs_past_its_deadline() {
        let now = std::time::Instant::now();
        assert!(super::pause_until(now) == std::time::Duration::ZERO);
        let soon = super::pause_until(now + std::time::Duration::from_millis(10));
        assert!(soon <= std::time::Duration::from_millis(10), "{soon:?}");
        let later = super::pause_until(now + std::time::Duration::from_secs(5));
        assert_eq!(later, std::time::Duration::from_millis(50));
    }

    #[test]
    fn a_lists_lock_is_named_as_every_release_names_it() {
        use super::RevocationList;
        use std::path::Path;
        // (the name older writers lock too, and the upgrade helper's)
        for (list, lock) in [
            ("/x/revoked-clients.json", "/x/revoked-clients.json.lock"),
            ("/x/clients.list", "/x/clients.json.lock"),
            ("/x/revoked", "/x/revoked.json.lock"),
            ("/x/.hidden", "/x/.hidden.json.lock"),
        ] {
            assert_eq!(
                RevocationList::lock_path_of(Path::new(list)),
                Path::new(lock)
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_goes_to_its_directorys_owner_only_where_that_is_no_shut_out() {
        use super::lock_takes_dir_owner;
        // (the VPN server's old lock in the web UI's directory: the web UI's)
        assert!(lock_takes_dir_owner((998, 998), (997, 997), 0o750));
        // (already its)
        assert!(!lock_takes_dir_owner((997, 997), (997, 997), 0o750));
        // (sticky: kept)
        assert!(!lock_takes_dir_owner((998, 998), (997, 997), 0o1770));
        // (a root-owned shared directory: kept, never root's)
        assert!(!lock_takes_dir_owner((1000, 1000), (0, 0), 0o777));
    }

    #[cfg(unix)]
    #[test]
    fn a_list_goes_to_its_directorys_owner_unless_shared_or_roots() {
        use super::list_owner;
        // (the directory's owner's, over another user's old list)
        assert_eq!(
            list_owner(Some((997, 997, 0o750)), Some((998, 998))),
            Some((997, 997))
        );
        // (sticky: the old list's; a new one its creator's)
        assert_eq!(
            list_owner(Some((997, 997, 0o1770)), Some((998, 998))),
            Some((998, 998))
        );
        assert_eq!(list_owner(Some((997, 997, 0o1770)), None), None);
        // (root's, group-writable: the old list's, as its lock's, never
        // root's; a new one root's)
        assert_eq!(
            list_owner(Some((0, 997, 0o770)), Some((998, 997))),
            Some((998, 997))
        );
        assert_eq!(list_owner(Some((0, 997, 0o770)), None), Some((0, 997)));
        // (a directory that cannot be read: the old list's)
        assert_eq!(list_owner(None, Some((998, 998))), Some((998, 998)));
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_others_write_through_its_world_bits_is_shared() {
        use super::shared_dir;
        assert!(shared_dir(0o1777, 997));
        assert!(shared_dir(0o777, 0));
        // (root's, the web UI's group writing it: a lock of its own group
        // still opens)
        assert!(!shared_dir(0o770, 0));
        assert!(!shared_dir(0o777, 997));
        assert!(!shared_dir(0o755, 0));
    }

    use super::*;

    #[cfg(unix)]
    #[test]
    fn root_writes_no_first_list_in_a_sticky_directory() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let shared = dir.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let path = shared.join("revoked-clients.json");
        let result = RevocationList::lock_within(&path, std::time::Duration::from_secs(1));
        if nix::unistd::geteuid().is_root() {
            assert!(result.is_err());
            assert!(!RevocationList::lock_path_of(&path).exists());
            // (also with a lock the web UI left, issuing, and no list)
            std::fs::write(RevocationList::lock_path_of(&path), "").unwrap();
            assert!(RevocationList::lock_within(&path, std::time::Duration::from_secs(1)).is_err());
        } else {
            assert!(result.is_ok(), "anyone else makes it, as its own");
            drop(result);
            assert!(
                RevocationList::lock_within(&path, std::time::Duration::from_secs(1)).is_ok(),
                "and takes it again"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_removed_while_waited_for_is_taken_afresh() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        let lock_path = RevocationList::lock_path_of(&path);
        let held = std::fs::File::create(&lock_path).unwrap();
        fs4::FileExt::try_lock(&held).unwrap();
        // (removed, then let go, while the other waits: as the upgrade
        // clears a stale lock)
        let remover = std::thread::spawn({
            let lock_path = lock_path.clone();
            move || {
                std::thread::sleep(std::time::Duration::from_millis(200));
                std::fs::remove_file(&lock_path).unwrap();
                drop(held);
            }
        });
        let lock = RevocationList::lock_within(&path, std::time::Duration::from_secs(5)).unwrap();
        remover.join().unwrap();
        let named = std::fs::metadata(&lock_path).unwrap();
        let locked = lock.metadata().unwrap();
        assert_eq!((named.dev(), named.ino()), (locked.dev(), locked.ino()));
    }

    #[cfg(unix)]
    #[test]
    fn a_lock_with_other_names_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        let other = dir.path().join("other");
        std::fs::write(&other, "").unwrap();
        std::fs::hard_link(&other, RevocationList::lock_path_of(&path)).unwrap();
        assert!(RevocationList::update(&path, |list| list.revoke("alice")).is_err());
        // (issuing, too: never read past it)
        assert!(
            RevocationList::with_lock(&path, |list| Ok(list.current_generation("alice"))).is_err()
        );
    }

    #[test]
    fn a_repeated_name_counts_at_its_highest_generation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked.json");
        std::fs::write(
            &path,
            r#"{"revoked":[{"name":"alice","revoked_through_generation":0},
                {"name":"alice","revoked_through_generation":3}]}"#,
        )
        .unwrap();
        let list = RevocationList::load(&path).unwrap();
        assert_eq!(list.revoked.len(), 1);
        assert_eq!(list.current_generation("alice"), 4);
        let list = RevocationList::update(&path, |l| l.revoke("alice")).unwrap();
        assert_eq!(list.revoked.len(), 1);
        assert!(list.is_revoked("alice", 4));
        assert!(!list.is_revoked("alice", 5));
    }

    #[test]
    fn merge_never_unrevokes() {
        let mut enforced = RevocationList::default();
        enforced.revoke("alice");
        enforced.revoke("alice");
        // The file was lost and recreated with only bob in it
        let mut file = RevocationList::default();
        file.revoke("bob");
        enforced.merge(&file);
        assert!(enforced.is_revoked("alice", 1));
        assert!(enforced.is_revoked("bob", 0));
        // An older generation for alice does not lower hers
        let mut older = RevocationList::default();
        older.revoke("alice");
        enforced.merge(&older);
        assert!(enforced.is_revoked("alice", 1));
    }

    #[test]
    fn empty_file_is_an_empty_list() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked.json");
        std::fs::write(&path, " \n").unwrap();
        assert_eq!(
            RevocationList::load(&path).unwrap(),
            RevocationList::default()
        );
        RevocationList::update(&path, |list| list.revoke("carol")).unwrap();
        assert!(RevocationList::load(&path).unwrap().is_revoked("carol", 0));
    }

    #[test]
    fn revocation_covers_issued_generations_only() {
        let mut list = RevocationList::default();
        assert_eq!(list.current_generation("alice"), 0);
        assert!(!list.is_revoked("alice", 0));

        list.revoke("alice");
        assert!(list.is_revoked("alice", 0), "existing certs are revoked");
        assert_eq!(list.current_generation("alice"), 1);
        assert!(!list.is_revoked("alice", 1), "a reissue must be valid");
        assert!(!list.is_revoked("bob", 0));

        list.revoke("alice");
        assert_eq!(list.revoked.len(), 1);
        assert!(list.is_revoked("alice", 1));
        assert!(!list.is_revoked("alice", 2));
    }

    #[test]
    fn generation_does_not_overflow() {
        let mut list = RevocationList {
            revoked: vec![RevokedClient {
                name: "alice".into(),
                revoked_through_generation: u64::MAX,
            }],
        };
        assert_eq!(list.current_generation("alice"), u64::MAX);
        list.revoke("alice");
        assert!(list.is_revoked("alice", u64::MAX));
    }

    #[test]
    fn concurrent_updates_are_not_lost() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        let threads: Vec<_> = (0..16)
            .map(|i| {
                let path = path.clone();
                std::thread::spawn(move || {
                    RevocationList::update(&path, |list| list.revoke(&format!("user{i}"))).unwrap();
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(RevocationList::load(&path).unwrap().revoked.len(), 16);
    }

    #[cfg(unix)]
    #[test]
    fn rewritten_list_stays_readable_under_a_strict_umask() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        RevocationList::default().save(&path).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o644);

        // Even if the existing list was made private, rewrites are readable
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        RevocationList::update(&path, |list| list.revoke("alice")).unwrap();
        assert_eq!(mode(&path), 0o644);
    }

    /// Held by the tests that time waits on the process-wide lock, which
    /// would otherwise lengthen each other's (tests run in parallel)
    fn timing_serial() -> std::sync::MutexGuard<'static, ()> {
        static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
        SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[test]
    fn a_revokes_wait_starts_once_this_process_lets_it_in() {
        let _serial = timing_serial();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        // (an issue in this process holds the process-wide lock 400ms,
        // another process the list's lock 150ms more: a revoke given 300ms
        // counts only its tries, never its wait to be let in, so gets it)
        let (ready, go) = std::sync::mpsc::channel();
        let holder = {
            let path = path.clone();
            std::thread::spawn(move || {
                let file = RevocationList::lock(&path).unwrap();
                let in_process = in_process_lock();
                ready.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(400));
                drop(in_process);
                std::thread::sleep(std::time::Duration::from_millis(150));
                drop(file);
            })
        };
        go.recv().unwrap();
        let revoked =
            RevocationList::update_within(&path, std::time::Duration::from_millis(300), |list| {
                list.revoke("alice")
            });
        holder.join().unwrap();
        assert!(revoked.is_ok(), "{:?}", revoked.err());
    }

    #[cfg(unix)]
    #[test]
    fn a_capped_issue_that_reads_past_its_lock_clears_the_window() {
        use std::os::unix::fs::PermissionsExt as _;
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let _serial = timing_serial();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        // (a window an earlier holder opened; the directory now unwritable,
        // so no lock can be made there: an issue reads past it)
        held_since()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(list_key(&path));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        // (this process's lock held past the cap, three times the 50ms
        // try: the issue's one try is past it)
        let (ready, go) = std::sync::mpsc::channel();
        let queue = std::thread::spawn(move || {
            let in_process = in_process_lock();
            ready.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(400));
            drop(in_process);
        });
        go.recv().unwrap();
        let issued = RevocationList::with_lock_within(&path, LOCK_TIMEOUT, |_| Ok(()));
        queue.join().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        issued.unwrap();
        // (no holder met: the window is closed, later issues wait in full)
        assert!(
            !held_since()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&list_key(&path))
        );
    }

    #[test]
    fn an_issues_wait_never_holds_this_processs_lock() {
        let _serial = timing_serial();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        // (the list's lock held 800ms, as by another process; an issue waits
        // for it, while this process's lock is taken here meanwhile: never
        // held through the wait, it is had at once)
        let (ready, go) = std::sync::mpsc::channel();
        let holder = {
            let path = path.clone();
            std::thread::spawn(move || {
                let file = RevocationList::lock(&path).unwrap();
                ready.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(800));
                drop(file);
            })
        };
        go.recv().unwrap();
        let issuer = {
            let path = path.clone();
            std::thread::spawn(move || {
                RevocationList::with_lock_within(&path, std::time::Duration::from_secs(5), |_| {
                    Ok(())
                })
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(200));
        let asked = std::time::Instant::now();
        drop(in_process_lock());
        let had = asked.elapsed();
        issuer.join().unwrap().unwrap();
        holder.join().unwrap();
        assert!(
            had < std::time::Duration::from_millis(300),
            "this process's lock held through the issue's wait: {had:?}"
        );
    }

    #[test]
    fn a_revoke_queued_in_this_process_still_gives_up_in_the_end() {
        let _serial = timing_serial();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        // (this process's lock held past three times the revoke's 400ms,
        // the list's lock 300ms more: let in only then, the revoke tries
        // once and gives up, never waiting its 400ms again for the lock)
        let (ready, go) = std::sync::mpsc::channel();
        let holder = {
            let path = path.clone();
            std::thread::spawn(move || {
                let file = RevocationList::lock(&path).unwrap();
                let in_process = in_process_lock();
                ready.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(1300));
                drop(in_process);
                std::thread::sleep(std::time::Duration::from_millis(300));
                drop(file);
            })
        };
        go.recv().unwrap();
        let revoked =
            RevocationList::update_within(&path, std::time::Duration::from_millis(400), |list| {
                list.revoke("alice")
            });
        holder.join().unwrap();
        let e = revoked.expect_err("waited past three times its timeout");
        assert!(e.to_string().contains("gave up after"), "{e}");
        // (no full wait timed out: later issues still wait in full)
        assert!(
            !held_since()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&list_key(&path))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_denied_lock_is_one_there_never_a_directory_unwritable() {
        use std::os::unix::fs::PermissionsExt as _;
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        // (a lock file there, not this user's to open)
        std::fs::write(RevocationList::lock_path_of(&path), b"").unwrap();
        std::fs::set_permissions(
            RevocationList::lock_path_of(&path),
            std::fs::Permissions::from_mode(0o000),
        )
        .unwrap();
        let e = RevocationList::update(&path, |list| list.revoke("alice")).unwrap_err();
        assert!(RevocationList::lock_denied(&e), "{e}");
        // (none there, the directory unwritable: never told as a lock file)
        std::fs::remove_file(RevocationList::lock_path_of(&path)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let e = RevocationList::update(&path, |list| list.revoke("alice")).unwrap_err();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!RevocationList::lock_denied(&e), "{e}");
    }

    #[test]
    fn only_the_lock_files_own_refusal_is_a_denied_lock() {
        let lock = std::path::Path::new("/l/revoked-clients.json.lock");
        let denied =
            RevocationList::lock_open_error(lock, std::io::ErrorKind::PermissionDenied.into());
        assert!(RevocationList::lock_denied(&denied));
        // (still one a place gives, read past when issuing)
        assert!(RevocationList::expected_lock_failure(&denied));
        // (another refusal of the same kind, e.g. the list unreadable)
        assert!(!RevocationList::lock_denied(&ConfigError::IoError(
            std::io::ErrorKind::PermissionDenied.into()
        )));
        assert!(!RevocationList::lock_denied(
            &RevocationList::lock_open_error(lock, std::io::ErrorKind::StorageFull.into())
        ));
    }

    #[test]
    fn only_a_holder_opens_the_short_retry_window() {
        let path = std::path::Path::new("/l/revoked-clients.json");
        let mut held = std::collections::HashSet::new();
        let would_block = |text: &str| -> Result<std::fs::File> {
            Err(ConfigError::IoError(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                text.to_string(),
            )))
        };
        // (a lock file that kept changing: no holder, no window)
        let changing: Result<std::fs::File> = Err(ConfigError::IoError(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            KeptChanging(format!("x {KEPT_CHANGING} while it was opened")),
        )));
        // (told by its type: a path naming the words is a holder still)
        let named = would_block(&format!("/{KEPT_CHANGING}/x is locked by another process"));
        assert!(RevocationList::note_attempt(&mut held, path, &named));
        held.clear();
        assert!(!RevocationList::note_attempt(&mut held, path, &changing));
        assert!(held.is_empty());
        // (a holder: the window; then kept changing: left as it was)
        assert!(RevocationList::note_attempt(
            &mut held,
            path,
            &would_block("x is locked by another process")
        ));
        assert!(held.contains(path));
        assert!(!RevocationList::note_attempt(&mut held, path, &changing));
        assert!(held.contains(path));
        // (another failure, e.g. a read-only place: closed)
        let other: Result<std::fs::File> = Err(ConfigError::IoError(
            std::io::ErrorKind::PermissionDenied.into(),
        ));
        assert!(!RevocationList::note_attempt(&mut held, path, &other));
        assert!(held.is_empty());
    }

    #[test]
    fn a_revoke_given_up_names_its_whole_wait() {
        let _serial = timing_serial();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        let _held = RevocationList::lock(&path).unwrap();
        let e =
            RevocationList::update_within(&path, std::time::Duration::from_millis(300), |list| {
                list.revoke("alice")
            })
            .unwrap_err();
        assert!(RevocationList::held_by_another(&e));
        assert!(e.to_string().contains("waited 300ms"), "{e}");
    }

    #[test]
    fn lock_wait_is_bounded() {
        let _serial = timing_serial();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        let held_lock = RevocationList::lock(&path).unwrap();
        let started = std::time::Instant::now();
        let err =
            RevocationList::lock_within(&path, std::time::Duration::from_millis(200)).unwrap_err();
        assert!(
            err.to_string().contains("locked by another process"),
            "{err}"
        );
        assert!(RevocationList::held_by_another(&err), "{err}");
        assert!(!RevocationList::expected_lock_failure(&err), "{err}");
        // (issuing, too, never reads past a lock another holds)
        let issued = RevocationList::with_lock_within(
            &path,
            std::time::Duration::from_millis(200),
            |list| Ok(list.current_generation("alice")),
        );
        assert!(issued.is_err(), "issued past a held lock");
        // (a later wait, the lock still held: refused at once, never a
        // full wait again)
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        let again_started = std::time::Instant::now();
        let again =
            RevocationList::with_lock_within(&path, std::time::Duration::from_secs(30), |list| {
                Ok(list.current_generation("alice"))
            });
        assert!(again.is_err());
        assert!(
            again_started.elapsed() < std::time::Duration::from_secs(5),
            "waited again"
        );
        // (long after, the lock still held: still only a short retry,
        // never a full wait again)
        std::thread::sleep(std::time::Duration::from_millis(250));
        // (wide margins: other tests in this binary, e.g. issuing ones, take
        // the process-wide lock too)
        let short = std::time::Duration::from_secs(1);
        let read = |list: &RevocationList| Ok(list.current_generation("alice"));
        // (a try ended by the cap, queued behind those other uses on a
        // slow machine, says so instead, and is tried again)
        let mut told = None;
        for _ in 0..20 {
            let later = std::time::Instant::now();
            let first = RevocationList::with_lock_within(&path, short, read).unwrap_err();
            let later_e = RevocationList::with_lock_within(&path, short, read).unwrap_err();
            let elapsed = later.elapsed();
            assert!(RevocationList::held_by_another(&first), "{first}");
            assert!(RevocationList::held_by_another(&later_e), "{later_e}");
            if [&first, &later_e]
                .iter()
                .any(|e| e.to_string().contains("queued behind this process"))
            {
                continue;
            }
            told = Some((later_e, elapsed));
            break;
        }
        let (later_e, elapsed) = told.expect("every try crowded out by this process");
        assert!(
            later_e.to_string().contains("since an earlier wait"),
            "{later_e}"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(600),
            "waited in full again while still held"
        );
        // (a revoke waits the whole time, never failing fast, and issuing
        // meanwhile is never queued behind its wait)
        let revoking = {
            let path = path.clone();
            std::thread::spawn(move || {
                RevocationList::update_within(&path, std::time::Duration::from_secs(5), |list| {
                    list.revoke("alice")
                })
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(150));
        let issuing = std::time::Instant::now();
        assert!(
            RevocationList::with_lock_within(&path, std::time::Duration::from_secs(30), read)
                .is_err()
        );
        assert!(
            issuing.elapsed() < std::time::Duration::from_secs(2),
            "issuing queued behind a revoke's wait"
        );
        drop(held_lock);
        assert!(revoking.join().unwrap().is_ok(), "a revoke failed fast");
        let held_lock = RevocationList::lock(&path).unwrap();
        // (once free, taken; held again later: a full wait first)
        drop(held_lock);
        assert!(RevocationList::with_lock_within(&path, short, read).is_ok());
        let _again = RevocationList::lock(&path).unwrap();
        let fresh = std::time::Instant::now();
        assert!(RevocationList::with_lock_within(&path, short, read).is_err());
        assert!(
            fresh.elapsed() >= std::time::Duration::from_millis(900),
            "no full wait after the lock was taken"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_lock_file_is_refused_without_hanging() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        let status = std::process::Command::new("mkfifo")
            .arg(RevocationList::lock_path_of(&path))
            .status()
            .unwrap();
        assert!(status.success());
        // Without O_NONBLOCK this open would block forever (no reader)
        let err = RevocationList::update(&path, |list| list.revoke("alice")).unwrap_err();
        // (told as a lock file to remove, in revokes and issues alike)
        assert!(RevocationList::lock_is_bad(&err), "{err}");
        assert!(err.to_string().contains("remove it"), "{err}");
        let err = RevocationList::with_lock(&path, |_| Ok(())).unwrap_err();
        assert!(RevocationList::lock_is_bad(&err), "{err}");
        // (a socket there, too)
        let socket_list = dir.path().join("socket.json");
        let _socket =
            std::os::unix::net::UnixListener::bind(RevocationList::lock_path_of(&socket_list))
                .unwrap();
        let err = RevocationList::update(&socket_list, |list| list.revoke("alice")).unwrap_err();
        assert!(RevocationList::lock_is_bad(&err), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_lock_file_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "x").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
        let path = dir.path().join("revoked-clients.json");
        std::os::unix::fs::symlink(&victim, RevocationList::lock_path_of(&path)).unwrap();

        assert!(RevocationList::update(&path, |list| list.revoke("alice")).is_err());
        let mode = std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
    }

    #[cfg(unix)]
    #[test]
    fn lock_file_is_private_unless_its_directory_is_group_writable() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o750)).unwrap();
        let path = dir.path().join("revoked-clients.json");
        RevocationList::update(&path, |list| list.revoke("alice")).unwrap();
        let lock = RevocationList::lock_path_of(&path);
        let mode = || std::fs::metadata(&lock).unwrap().permissions().mode() & 0o777;
        // (the group, e.g. the VPN server's, may read the list, never lock it)
        assert_eq!(mode(), 0o600);
        // (a group-writable directory's group shares it)
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        RevocationList::update(&path, |list| list.revoke("carol")).unwrap();
        assert_eq!(mode(), 0o660);

        // A world-writable lock file from an earlier version is tightened
        std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o666)).unwrap();
        RevocationList::update(&path, |list| list.revoke("bob")).unwrap();
        assert_eq!(mode(), 0o660);
        assert_eq!(RevocationList::load(&path).unwrap().revoked.len(), 3);
    }

    #[cfg(unix)]
    #[test]
    fn issuance_reads_a_read_only_list_without_the_lock() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        let mut list = RevocationList::default();
        list.revoke("alice");
        list.save(&path).unwrap();

        // Directory not writable: the lock file cannot be created
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        let generation =
            RevocationList::with_lock(&path, |list| Ok(list.current_generation("alice")));
        let update = RevocationList::update(&path, |list| list.revoke("bob"));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(generation.unwrap(), 1);
        // root bypasses directory permissions, so only check as non-root
        if !std::fs::metadata("/proc/self")
            .map(|m| {
                use std::os::unix::fs::MetadataExt as _;
                m.uid() == 0
            })
            .unwrap_or(false)
        {
            assert!(update.is_err(), "writing still needs the lock");
        }
    }

    #[test]
    fn roundtrips_and_missing_file_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        assert_eq!(
            RevocationList::load(&path).unwrap(),
            RevocationList::default()
        );

        let mut list = RevocationList::default();
        list.revoke("alice");
        list.save(&path).unwrap();
        assert_eq!(RevocationList::load(&path).unwrap(), list);
    }

    #[test]
    fn a_lock_refused_for_what_it_is_is_no_expected_failure() {
        // (root's in a shared directory: for its place, read past quietly)
        #[cfg(unix)]
        assert!(RevocationList::expected_lock_failure(
            &RevocationList::shared_dir_refusal(Path::new("/srv/l.json"))
        ));
        use std::io::ErrorKind;
        for kind in [
            ErrorKind::ReadOnlyFilesystem,
            ErrorKind::PermissionDenied,
            ErrorKind::NotFound,
        ] {
            assert!(RevocationList::expected_lock_failure(
                &ConfigError::IoError(kind.into())
            ));
        }
        assert!(!RevocationList::expected_lock_failure(
            &RevocationList::bad_lock("has other names".into())
        ));
        assert!(RevocationList::expected_lock_failure(
            &ConfigError::IoError(std::io::Error::from_raw_os_error(libc::ENOLCK))
        ));
        assert!(RevocationList::expected_lock_failure(
            &ConfigError::IoError(ErrorKind::Unsupported.into())
        ));
        // (a full disk, or quota, where the lock file cannot be made: the
        // list still read, as issuing only reads it)
        assert!(RevocationList::expected_lock_failure(
            &ConfigError::IoError(ErrorKind::StorageFull.into())
        ));
        #[cfg(unix)]
        assert!(RevocationList::expected_lock_failure(
            &ConfigError::IoError(std::io::Error::from_raw_os_error(libc::EDQUOT))
        ));
        assert!(!RevocationList::expected_lock_failure(
            &ConfigError::IoError(ErrorKind::InvalidData.into())
        ));
    }
}

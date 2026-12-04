//! Client certificate revocation
//!
//! Clients are identified by certificate Common Name. Revoking a client
//! invalidates every certificate issued to that name at or before the
//! revocation time; certificates issued afterwards (a reissue) are valid.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{ConfigError, Result};

/// A revoked client
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedClient {
    /// Client name (certificate Common Name)
    pub name: String,
    /// Revocation time, seconds since the Unix epoch
    pub revoked_at_unix: u64,
}

/// The persisted list of revoked clients
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationList {
    /// Revoked clients, one entry per name
    #[serde(default)]
    pub revoked: Vec<RevokedClient>,
}

impl RevocationList {
    /// Load the list; a missing file is an empty list
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|e| ConfigError::SerializationError(format!("{}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Load, change and save the list under an exclusive file lock, so
    /// concurrent writers (e.g. several web UI replicas) cannot lose an
    /// update
    pub fn update(path: &Path, change: impl FnOnce(&mut Self)) -> Result<Self> {
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path.with_extension("json.lock"))?;
        fs4::FileExt::lock(&lock)?;

        let mut list = Self::load(path)?;
        change(&mut list);
        list.save(path)?;
        Ok(list) // the lock is released when `lock` is dropped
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
        let written = std::fs::File::create(&tmp).and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        });
        if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, path)) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        // Make the rename itself durable (directories can't be opened for
        // syncing on Windows; the rename is atomic there regardless).
        #[cfg(unix)]
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    }

    /// Revoke every certificate issued to `name` up to `now_unix`
    pub fn revoke(&mut self, name: &str, now_unix: u64) {
        match self.revoked.iter_mut().find(|r| r.name == name) {
            Some(entry) => entry.revoked_at_unix = entry.revoked_at_unix.max(now_unix),
            None => self.revoked.push(RevokedClient {
                name: name.to_string(),
                revoked_at_unix: now_unix,
            }),
        }
    }

    /// The earliest `not_before` (Unix seconds) a new certificate for
    /// `name` may have without being revoked: `now_unix`, or the second
    /// after the name's revocation cutoff if that is later.
    pub fn earliest_valid_not_before(&self, name: &str, now_unix: u64) -> u64 {
        self.revoked
            .iter()
            .filter(|r| r.name == name)
            .map(|r| r.revoked_at_unix + 1)
            .fold(now_unix, u64::max)
    }

    /// Whether a certificate for `name` that became valid at
    /// `not_before_unix` is revoked
    pub fn is_revoked(&self, name: &str, not_before_unix: u64) -> bool {
        self.revoked
            .iter()
            .any(|r| r.name == name && not_before_unix <= r.revoked_at_unix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revocation_covers_earlier_certs_only() {
        let mut list = RevocationList::default();
        list.revoke("alice", 1_000);

        assert!(list.is_revoked("alice", 500));
        assert!(list.is_revoked("alice", 1_000));
        assert!(!list.is_revoked("alice", 1_001), "a reissue must be valid");
        assert!(!list.is_revoked("bob", 500));
    }

    #[test]
    fn reissue_in_the_revocation_second_starts_after_the_cutoff() {
        let mut list = RevocationList::default();
        list.revoke("alice", 1_000);
        let not_before = list.earliest_valid_not_before("alice", 1_000);
        assert_eq!(not_before, 1_001);
        assert!(!list.is_revoked("alice", not_before));
        assert_eq!(list.earliest_valid_not_before("alice", 5_000), 5_000);
        assert_eq!(list.earliest_valid_not_before("bob", 1_000), 1_000);
    }

    #[test]
    fn revoking_again_moves_the_cutoff_forward_only() {
        let mut list = RevocationList::default();
        list.revoke("alice", 1_000);
        list.revoke("alice", 2_000);
        list.revoke("alice", 1_500);
        assert_eq!(list.revoked.len(), 1);
        assert!(list.is_revoked("alice", 1_999));
    }

    #[test]
    fn concurrent_updates_are_not_lost() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("revoked-clients.json");
        let threads: Vec<_> = (0..16)
            .map(|i| {
                let path = path.clone();
                std::thread::spawn(move || {
                    RevocationList::update(&path, |list| list.revoke(&format!("user{i}"), 7))
                        .unwrap();
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(RevocationList::load(&path).unwrap().revoked.len(), 16);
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
        list.revoke("alice", 42);
        list.save(&path).unwrap();
        assert_eq!(RevocationList::load(&path).unwrap(), list);
    }
}

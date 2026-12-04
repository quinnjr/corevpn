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

    /// Save the list atomically (write a temporary file, then rename)
    pub fn save(&self, path: &Path) -> Result<()> {
        let text = serde_json::to_string_pretty(self)
            .map_err(|e| ConfigError::SerializationError(e.to_string()))?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, path)?;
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
    fn revoking_again_moves_the_cutoff_forward_only() {
        let mut list = RevocationList::default();
        list.revoke("alice", 1_000);
        list.revoke("alice", 2_000);
        list.revoke("alice", 1_500);
        assert_eq!(list.revoked.len(), 1);
        assert!(list.is_revoked("alice", 1_999));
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

//! Client Configuration Generator

use std::path::Path;

use corevpn_crypto::{Certificate, CertificateAuthority};

use crate::{ClientConfigBuilder, ConfigError, Result, ServerConfig};

/// Client configuration generator
pub struct ConfigGenerator {
    /// Server configuration
    server_config: ServerConfig,
    /// Certificate Authority
    ca: CertificateAuthority,
    /// CA certificate PEM
    ca_cert_pem: String,
    /// tls-auth key (if enabled)
    ta_key: Option<String>,
}

impl ConfigGenerator {
    /// Create a new config generator
    pub fn new(
        server_config: ServerConfig,
        ca: CertificateAuthority,
        ta_key: Option<String>,
    ) -> Self {
        let ca_cert_pem = ca.certificate_pem().to_string();
        Self {
            server_config,
            ca,
            ca_cert_pem,
            ta_key,
        }
    }

    /// Generate client configuration, its certificate lasting the
    /// configured `client_cert_lifetime_days`
    pub fn generate_client_config(
        &self,
        username: &str,
        email: Option<&str>,
    ) -> Result<GeneratedConfig> {
        self.generate_client_config_lasting(
            username,
            email,
            self.server_config.security.client_cert_lifetime_days,
        )
    }

    /// Generate client configuration, its certificate lasting `days`: at
    /// least one, at most the configured `client_cert_lifetime_days`
    pub fn generate_client_config_lasting(
        &self,
        username: &str,
        email: Option<&str>,
        days: u32,
    ) -> Result<GeneratedConfig> {
        let most = self.server_config.security.client_cert_lifetime_days;
        if days == 0 || days > most {
            return Err(ConfigError::ValidationError(format!(
                "A client certificate lasts 1 to {most} days \
                 (security.client_cert_lifetime_days), not {days}"
            )));
        }
        // Only names that can later be revoked exactly
        if !crate::revocation::is_valid_client_name(username) {
            return Err(ConfigError::ValidationError(format!(
                "Invalid client name {:?}: 1-64 characters, no surrounding spaces or \
                 control characters",
                username
            )));
        }

        // Issue the client certificate in the name's current revocation
        // generation, under the list's lock so a concurrent revocation
        // cannot slip in between reading the generation and issuing.
        let (cert, revocation_generation) = crate::RevocationList::with_lock(
            &self.server_config.revocation_list_path(),
            |revocations| {
                let generation = revocations.current_generation(username);
                self.ca
                    .issue_client_certificate_for_generation(username, email, days, generation)
                    .map(|cert| (cert, generation))
                    .map_err(|e| ConfigError::ValidationError(e.to_string()))
            },
        )?;

        // Build client config
        let mut builder =
            ClientConfigBuilder::new(username, &self.server_config.server.public_host)
                .port(self.server_config.server.listen_addr.port())
                .protocol(&self.server_config.server.protocol)
                .ca_cert(&self.ca_cert_pem)
                .client_cert(&cert.cert_pem)
                .client_key(&cert.key_pem)
                .cipher(&self.map_cipher(&self.server_config.security.cipher))
                .reneg_sec(self.server_config.security.reneg_sec);

        // Add tls-auth if enabled
        if let Some(ta_key) = &self.ta_key {
            builder = builder.tls_auth(ta_key, 1);
        }

        // Add compression stub (disabled for security)
        builder = builder.extra_option("compress stub-v2");

        let config = builder.build();
        // Validate configuration before generating .ovpn content
        config
            .validate()
            .map_err(|e| ConfigError::ValidationError(format!("Invalid client config: {}", e)))?;
        let ovpn_content = config.to_ovpn();

        Ok(GeneratedConfig {
            username: username.to_string(),
            ovpn_content,
            certificate: cert,
            revocation_generation,
        })
    }

    /// Generate mobile-optimized client configuration
    pub fn generate_mobile_config(
        &self,
        username: &str,
        email: Option<&str>,
    ) -> Result<GeneratedConfig> {
        let mut generated = self.generate_client_config(username, email)?;

        // Build with mobile optimizations
        let mut builder =
            ClientConfigBuilder::new(username, &self.server_config.server.public_host)
                .port(self.server_config.server.listen_addr.port())
                .protocol(&self.server_config.server.protocol)
                .ca_cert(&self.ca_cert_pem)
                .client_cert(&generated.certificate.cert_pem)
                .client_key(&generated.certificate.key_pem)
                .cipher(&self.map_cipher(&self.server_config.security.cipher))
                .reneg_sec(self.server_config.security.reneg_sec)
                .extra_option("connect-retry 2")
                .extra_option("connect-retry-max 5")
                .extra_option("auth-retry interact")
                .extra_option("compress stub-v2");

        if let Some(ta_key) = &self.ta_key {
            builder = builder.tls_auth(ta_key, 1);
        }

        let config = builder.build();
        // Validate configuration before generating .ovpn content
        config
            .validate()
            .map_err(|e| ConfigError::ValidationError(format!("Invalid mobile config: {}", e)))?;
        // (the first config, holding the same private key, wiped)
        let mut first = std::mem::replace(&mut generated.ovpn_content, config.to_ovpn());
        zeroize::Zeroize::zeroize(&mut first);

        Ok(generated)
    }

    fn map_cipher(&self, cipher: &str) -> String {
        match cipher.to_lowercase().as_str() {
            "chacha20-poly1305" => "CHACHA20-POLY1305".to_string(),
            "aes-256-gcm" => "AES-256-GCM".to_string(),
            _ => "AES-256-GCM".to_string(),
        }
    }
}

/// The default file name of a client's config (path separators and other
/// awkward characters replaced; different names can share one)
pub fn client_config_filename(username: &str) -> String {
    format!("{}.ovpn", username.replace(['@', '.', ' ', '/', '\\'], "_"))
}

/// Generated client configuration
#[derive(Debug, Clone)]
pub struct GeneratedConfig {
    /// Username
    pub username: String,
    /// .ovpn file contents
    pub ovpn_content: String,
    /// Certificate and keys
    pub certificate: Certificate,
    /// The name's revocation generation it was issued in (see
    /// [`crate::RevocationList::is_revoked`])
    pub revocation_generation: u64,
}

/// (the config and its private key wiped once dropped)
impl Drop for GeneratedConfig {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.ovpn_content.zeroize();
        self.certificate.key_pem.zeroize();
    }
}

impl GeneratedConfig {
    /// Get filename for the .ovpn file
    ///
    /// Client names are kept exactly (they are the certificate name), so
    /// path separators are replaced here: the name never becomes a path.
    pub fn filename(&self) -> String {
        client_config_filename(&self.username)
    }

    /// Save to file
    pub fn save(&self, dir: &Path) -> Result<std::path::PathBuf> {
        // Sanitize filename - reject any path separators or parent directory references
        let filename = self.filename();
        if filename.contains(std::path::MAIN_SEPARATOR) || filename.contains("..") {
            return Err(crate::ConfigError::ValidationError(
                "Invalid filename: contains path separators or parent directory references".into(),
            ));
        }

        // Ensure directory exists and is actually a directory
        if !dir.exists() {
            std::fs::create_dir_all(dir)?;
        }
        if !dir.is_dir() {
            return Err(crate::ConfigError::ValidationError(
                "Target path is not a directory".into(),
            ));
        }

        // Canonicalize the directory to resolve symlinks
        let canonical_dir = dir.canonicalize().map_err(crate::ConfigError::IoError)?;

        // Build the final path - using join() ensures we can't escape the directory
        // as long as filename doesn't contain path separators (which we already checked)
        let path = canonical_dir.join(&filename);

        // Verify the path is still within the canonical directory
        // This prevents path traversal attacks even if join() somehow allows it
        // Since the file doesn't exist yet, we check that the path's parent is within canonical_dir
        if let Some(parent) = path.parent() {
            // Canonicalize the parent to resolve any symlinks
            let canonical_parent = parent.canonicalize().map_err(crate::ConfigError::IoError)?;

            // Ensure the canonical parent is within the canonical directory
            if !canonical_parent.starts_with(&canonical_dir) {
                return Err(crate::ConfigError::ValidationError(
                    "Path traversal detected: final path outside target directory".into(),
                ));
            }
        } else {
            // This shouldn't happen, but be defensive
            return Err(crate::ConfigError::ValidationError(
                "Invalid path: no parent directory".into(),
            ));
        }

        // Additional check: ensure the filename itself doesn't contain any path components
        // This is redundant but provides defense in depth
        if path != canonical_dir.join(&filename) {
            return Err(crate::ConfigError::ValidationError(
                "Path traversal detected: invalid path construction".into(),
            ));
        }

        // Never over an existing file: different client names can share a
        // file name, and that file holds another client's private key
        write_new_private_file(&path, self.ovpn_content.as_bytes())?;
        Ok(path)
    }
}

/// Read a text file the VPN server may have planted something at (its data
/// directory): opened without blocking (a FIFO cannot hang the reader), only
/// a regular file (after links, as Kubernetes Secret files are), and at most
/// `limit` bytes (a larger file is an error).
pub fn read_regular_file(path: &Path, limit: u64) -> std::io::Result<String> {
    use std::io::Read;
    // (not secret: read plainly, without wiping buffers)
    let file = open_regular_file(path)?;
    // (the size checked before the text: a cut inside a character past the
    // limit is "larger", not "not text")
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{}: larger than {limit} bytes", path.display()),
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{}: not text", path.display()),
        )
    })
}

/// [`read_regular_file`] for a private key: the text is wiped when dropped,
/// and so is every buffer that held it on the way (also when reading fails)
pub fn read_secret_file(path: &Path, limit: u64) -> std::io::Result<zeroize::Zeroizing<String>> {
    let file = open_regular_file(path)?;
    let mut bytes = read_secret_bytes(file, path, limit)?;
    match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(text) => Ok(zeroize::Zeroizing::new(text)),
        Err(e) => {
            // (wiped too)
            drop(zeroize::Zeroizing::new(e.into_bytes()));
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{}: not text", path.display()),
            ))
        }
    }
}

/// All of `file` (opened from `path`), at most `limit` bytes, in a buffer
/// wiped when dropped, as every one it grew through was
pub(crate) fn read_secret_bytes(
    mut file: std::fs::File,
    path: &Path,
    limit: u64,
) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let too_large = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{}: larger than {limit} bytes", path.display()),
        )
    };
    // (sized from the file; grown only by hand, into a new buffer with the
    // old one wiped, should the file grow while read: a Vec growing itself
    // would leave partial copies in freed memory)
    let size = file.metadata()?.len().min(limit).saturating_add(1);
    let mut bytes = zeroize::Zeroizing::new(vec![0u8; usize::try_from(size).unwrap_or(1)]);
    let mut filled = 0;
    loop {
        if filled == bytes.len() {
            if filled as u64 > limit {
                return Err(too_large());
            }
            let grown = (filled as u64)
                .saturating_mul(2)
                .clamp(1, limit.saturating_add(1));
            let mut bigger =
                zeroize::Zeroizing::new(vec![0u8; usize::try_from(grown).unwrap_or(usize::MAX)]);
            bigger[..filled].copy_from_slice(&bytes[..filled]);
            bytes = bigger;
        }
        match file.read(&mut bytes[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if filled as u64 > limit {
        return Err(too_large());
    }
    // (shortened in place: nothing freed)
    bytes.truncate(filled);
    Ok(bytes)
}

/// Open `path` for reading only if it is a regular file, without blocking
/// on a FIFO (see [`read_regular_file`]); `InvalidData` for anything else
pub fn open_regular_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{}: not a regular file", path.display()),
        ));
    }
    Ok(file)
}

/// Write a file only its owner can read (it holds a private key), e.g. a
/// client config; a new file stays the writer's. See
/// `write_file_atomically`.
pub fn write_private_file(path: &Path, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    write_file_atomically(path, content.as_ref(), 0o600, None, true, true)
}

/// Like [`write_private_file`], but never replaces an existing file
/// ([`std::io::ErrorKind::AlreadyExists`]), even one created meanwhile
pub fn write_new_private_file(path: &Path, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    write_file_atomically(path, content.as_ref(), 0o600, None, false, true)
}

/// Create `path` (never an existing file, nor through a symlink) with
/// `content` and `mode`; a partly written file is removed
fn create_new_file(path: &Path, content: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    // create_new: O_CREAT|O_EXCL, which also refuses a symlink at the name
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(path)?;
    let written = file.write_all(content).and_then(|()| file.sync_all());
    if written.is_err() {
        drop(file);
        let _ = std::fs::remove_file(path);
    }
    written
}

/// Standard output or error, or an inherited descriptor, named as a path
/// (`/dev/stdout`, `/dev/stderr`, `/dev/fd/N`, `/proc/self/fd/N`)
fn is_stream_path(path: &Path) -> bool {
    if path == Path::new("/dev/stdout") || path == Path::new("/dev/stderr") {
        return true;
    }
    let numbered = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    numbered
        && matches!(
            path.parent().and_then(Path::to_str),
            Some("/dev/fd" | "/proc/self/fd")
        )
}

/// Whose ownership a service file written for `like` (in `dir`) takes: the
/// file it replaces, if it is a regular file, else the directory's; none
/// (the writer's, e.g. root's) for one that may not yield to the
/// directory's owner, e.g. the CA key in the server's data directory,
/// whose owner is the server's user.
#[cfg(unix)]
fn owner_of(like: &Path, dir: &Path, root_yields: bool) -> Option<std::fs::Metadata> {
    let file = std::fs::symlink_metadata(like)
        .ok()
        .filter(|m| m.file_type().is_file());
    let dir = std::fs::metadata(dir).ok();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // (a root-owned file in a directory of another user's, e.g. one an
        // older setup wrote as root, takes the directory's owner: the
        // service could not read it otherwise)
        if let (Some(f), Some(d)) = (&file, &dir) {
            if dir_owner_wins(root_yields, f.uid(), d.uid()) {
                return dir;
            }
        }
    }
    // (nor an old file's owner other than root, e.g. a CA key an older
    // setup gave the server's user: the writer's instead)
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !root_yields && file.as_ref().is_some_and(|f| f.uid() != 0) {
            return None;
        }
    }
    file.or_else(|| dir.filter(|_| root_yields))
}

/// Whether a file owned by `file_uid` in a directory owned by `dir_uid` is
/// replaced by one of the directory's owner: when only root owns the file,
/// and the file may yield (never the CA key)
fn dir_owner_wins(root_yields: bool, file_uid: u32, dir_uid: u32) -> bool {
    root_yields && file_uid == 0 && dir_uid != 0
}

/// Write `content` to `path` atomically with the given mode.
///
/// The content goes to a new temporary file in the same directory, which is
/// fsynced and renamed over `path`: a symlink planted at `path` is replaced,
/// never followed. With `owner_like` (the service's own files), the new file
/// takes the owner of that regular file (the one it replaces, or the one a
/// staged file will replace), or else the directory's; otherwise it is the
/// writer's. Only root can give a file away; for anyone
/// else it simply stays theirs.
///
/// Where the directory is not writable but an existing regular file at
/// `path` is, that file is rewritten in place (never through a symlink).
///
/// Only a path that is itself a device, FIFO or socket (not a symlink to
/// one), or names standard output/error or an inherited descriptor (e.g.
/// `--output /dev/stdout`), is written through instead, unless
/// `through_devices` is off (then it is replaced like any file).
fn write_file_atomically(
    path: &Path,
    content: &[u8],
    mode: u32,
    owner_like: Option<(&Path, bool)>,
    replace: bool,
    through_devices: bool,
) -> std::io::Result<()> {
    use std::io::Write;
    #[cfg(unix)]
    let device = {
        use std::os::unix::fs::FileTypeExt;
        std::fs::symlink_metadata(path).is_ok_and(|m| {
            let kind = m.file_type();
            kind.is_char_device() || kind.is_fifo() || kind.is_socket()
        })
    };
    #[cfg(not(unix))]
    let device = false;
    if through_devices && (device || is_stream_path(path)) {
        // Appending: a reopened /dev/stdout has its own offset, so writing
        // from 0 would overwrite what the redirected file already holds
        // (`>>`); on a device or pipe it makes no difference
        let mut out = std::fs::OpenOptions::new().append(true).open(path)?;
        return out.write_all(content);
    }

    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no file name"))?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    // A shortened name keeps the temporary one within the file name limit
    let name = name.to_string_lossy();
    let mut short = name.len().min(100);
    while !name.is_char_boundary(short) {
        short -= 1;
    }
    let temp = dir.join(format!(
        ".{}.{}.{}.tmp",
        &name[..short],
        std::process::id(),
        nonce
    ));

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = match options.open(&temp) {
        Ok(file) => file,
        Err(e) if replace && e.kind() == std::io::ErrorKind::PermissionDenied => {
            // (its own error too, e.g. a full disk, never hidden behind
            // the one that sent it here, whose kind callers act on)
            return rewrite_in_place(path, content, mode).map_err(|re| {
                std::io::Error::new(e.kind(), format!("{e}; rewriting it in place: {re}"))
            });
        }
        Err(e) => return Err(e),
    };
    let written = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            file.set_permissions(std::fs::Permissions::from_mode(mode))?;
            // Only the service's own files take another owner (the file they
            // replace, else the directory's); anything else stays the
            // writer's, so a file planted at the name (or the directory's
            // owner) never gets a client's key
            let owner = owner_like.and_then(|(like, root_yields)| owner_of(like, dir, root_yields));
            if let Some(owner) = owner {
                // Not permitted (or a no-op) unless root, which is fine
                let _ = std::os::unix::fs::fchown(&file, Some(owner.uid()), Some(owner.gid()));
            }
        }
        file.write_all(content)?;
        file.sync_all()?;
        if replace {
            std::fs::rename(&temp, path)
        } else {
            // A hard link fails if the name exists (unlike a rename)
            match std::fs::hard_link(&temp, path) {
                Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
                    // No hard links here (e.g. vfat, exFAT, some CIFS)
                    create_new_file(path, content, mode)
                }
                linked => linked,
            }
        }
    })();
    if written.is_err() || !replace {
        let _ = std::fs::remove_file(&temp);
    }
    written?;
    #[cfg(unix)]
    {
        // Make the rename durable
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

/// Rewrite an existing regular file in place (its directory is not
/// writable), never through a symlink, restricting its mode first
fn rewrite_in_place(path: &Path, content: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    #[cfg(test)]
    if FAIL_REWRITE.get().is_some_and(|name| path.ends_with(name)) {
        FAIL_REWRITE.set(None);
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .and_then(|f| f.set_len(0));
        return Err(std::io::Error::other("disk full"));
    }
    let mut options = std::fs::OpenOptions::new();
    // (read too: the old text is kept from this handle, never through a
    // second open that a link put there since could redirect)
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let mut file = options.open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    // (its old mode kept, put back with its old text should the rewrite
    // fail: nothing replaced, nothing changed)
    let old_mode = file.metadata()?.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    // (the new text first, padded with blank lines to the old length, and
    // synced, before the file is cut to it: a write that fails, e.g. on a
    // full disk, never leaves it empty, as cutting it first would)
    // (a write that fails partway, e.g. on a full disk, longer text or not
    // (copy-on-write filesystems need new blocks to overwrite), would leave
    // a mix of new and old: the old text is kept to put back, in a buffer
    // wiped when dropped, as it may be a private key; padding is written
    // in bounded chunks, never a second buffer)
    // (with room for the file growing while read, e.g. appended to: the
    // length padded to is what was read)
    let old = (|| {
        use std::io::{Seek, SeekFrom};
        let len = file.metadata()?.len();
        let old = read_secret_bytes(file.try_clone()?, path, len.saturating_add(1 << 20))?;
        file.seek(SeekFrom::Start(0))?;
        Ok(old)
    })();
    let old = match old {
        Ok(old) => old,
        Err(e) => {
            let _ = file.set_permissions(old_mode);
            return Err(e);
        }
    };
    let old_len = old.len() as u64;
    let written = (|| -> std::io::Result<()> {
        #[cfg(test)]
        if FAIL_GROWING.get().is_some_and(|name| path.ends_with(name)) {
            FAIL_GROWING.set(None);
            file.write_all(&content[..content.len() / 2])?;
            return Err(std::io::Error::other("disk full"));
        }
        file.write_all(content)?;
        write_padding(&mut file, old_len.saturating_sub(content.len() as u64))?;
        file.sync_all()?;
        // (cut to the new text: one failing here, too, puts the old text
        // and mode back, never leaving the new one padded)
        #[cfg(test)]
        if FAIL_CUT.get() {
            return Err(std::io::Error::other("I/O error"));
        }
        file.set_len(content.len() as u64)?;
        file.sync_all()
    })();
    if let Err(e) = written {
        use std::io::{Seek, SeekFrom};
        #[cfg(test)]
        let put_back: std::io::Result<()> = if FAIL_PUT_BACK.get() {
            Err(std::io::Error::other("disk full"))
        } else {
            Ok(())
        };
        #[cfg(not(test))]
        let put_back: std::io::Result<()> = Ok(());
        let _ = put_back
            .and_then(|()| file.seek(SeekFrom::Start(0)))
            .and_then(|_| file.write_all(&old))
            .and_then(|_| file.set_len(old.len() as u64))
            .and_then(|_| file.sync_all());
        // (whatever became of the text: never left tighter than it was)
        let _ = file.set_permissions(old_mode);
        return Err(e);
    }
    Ok(())
}

/// Whether `path` is anywhere under `data_dir` (e.g. `keys/ca.key`): a
/// CA key there never takes the directory's owner, the server's user. By
/// its names as written or resolved (links in its directory followed, its
/// own name never), either way.
pub fn in_data_dir(path: &Path, data_dir: &Path) -> bool {
    // (its directory resolved, `..` and links followed: never
    // `data/../elsewhere`; its own name never followed, so a link planted
    // at it, e.g. by the data directory's owner, is still in it)
    use crate::server::joined;
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return false;
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let resolved_data_dir = joined(data_dir, Path::new("."));
    let resolved = joined(dir, Path::new(".")).join(name);
    // (or by its names alone, links never followed: a link the data
    // directory's owner put on the way, e.g. `keys` leading to its own
    // directory elsewhere, never makes the key that directory's owner's)
    let named = lexical(&dir.join(name));
    let named_data_dir = lexical(data_dir);
    (resolved != resolved_data_dir && resolved.starts_with(&resolved_data_dir))
        || (named != named_data_dir && named.starts_with(&named_data_dir))
}

/// `path`, absolute, with `.` and `..` taken by name (links never
/// followed, as the path is written)
fn lexical(path: &Path) -> std::path::PathBuf {
    use std::path::Component;
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut out = std::path::PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// Refuses a CA key's directory below `data_dir` (never `data_dir` itself)
/// that is, or lies under, a link or a directory not the writer's: the
/// data directory's owner, the server's user, could otherwise lead the key
/// to a place of its own, or swap it for its own key
fn check_key_dir_in_data_dir(key: &Path, data_dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use crate::server::joined;
        let Some(parent) = key.parent() else {
            return Ok(());
        };
        // (the key's directory as written and resolved, below the data
        // directory as written or resolved: a data directory that is a
        // link, the key named through its target, is still checked)
        let dirs = [lexical(parent), joined(parent, Path::new("."))];
        let data_dirs = [lexical(data_dir), joined(data_dir, Path::new("."))];
        for (dir, base) in dirs
            .iter()
            .flat_map(|dir| data_dirs.iter().map(move |base| (dir, base)))
        {
            if let Ok(below) = dir.strip_prefix(base) {
                check_dirs_below(base, below, data_dir)?;
            }
        }
        // (and below any name on the way, as written, that leads to the
        // data directory: e.g. one reached through a link higher up, as
        // macOS's /var is, or through a link to the data directory)
        let real_data = joined(data_dir, Path::new("."));
        let written = lexical(parent);
        for base in written.ancestors() {
            if joined(base, Path::new(".")) == real_data {
                if let Ok(below) = written.strip_prefix(base) {
                    check_dirs_below(base, below, data_dir)?;
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (key, data_dir);
    }
    Ok(())
}

/// Refuses any of `below`'s directories, walked down from `base` (the data
/// directory `data_dir`), that is a link or not the writer's
#[cfg(unix)]
fn check_dirs_below(base: &Path, below: &Path, data_dir: &Path) -> std::io::Result<()> {
    {
        use std::os::unix::fs::MetadataExt;
        let mut at = base.to_path_buf();
        for component in below.components() {
            at.push(component);
            // (not there yet: made, the writer's, before the key is written)
            let m = match std::fs::symlink_metadata(&at) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                m => m?,
            };
            // (a link is never a directory here: its own metadata, unfollowed)
            if !m.is_dir() || m.uid() != nix::unistd::geteuid().as_raw() {
                return Err(std::io::Error::other(format!(
                    "{} is a link, or not a directory this user owns, in the data \
                     directory {}, whose owner could lead the CA key elsewhere or \
                     replace it: name a place outside it (e.g. \
                     /var/lib/corevpn-ca/ca.key), or make it a directory of this user's",
                    at.display(),
                    data_dir.display()
                )));
            }
        }
    }
    Ok(())
}

/// Writes `count` newlines to `file`, in bounded chunks: never a buffer
/// the size of the text an in-place rewrite pads to
pub(crate) fn write_padding(file: &mut impl std::io::Write, count: u64) -> std::io::Result<()> {
    let blank = [b'\n'; 8192];
    let mut left = count;
    while left > 0 {
        let n = usize::try_from(left.min(blank.len() as u64)).unwrap_or(blank.len());
        file.write_all(&blank[..n])?;
        left -= n as u64;
    }
    Ok(())
}

/// Initialize server PKI (CA, server cert, ta.key) in `data_dir`
pub fn initialize_pki(
    data_dir: &Path,
    server_cn: &str,
    organization: &str,
) -> Result<(CertificateAuthority, String)> {
    initialize_pki_with_ca_key(data_dir, &data_dir.join("ca.key"), server_cn, organization)
}

/// Whether `ca_key` (already joined to `data_dir`, which may be relative) is
/// another PKI file in `data_dir`, or a name setup stages or backs one up
/// at: both would be written at one name, and one lost. Compared resolved:
/// `..` or a linked directory can lead to one too.
pub fn clashes_with_pki_file(ca_key: &Path, data_dir: &Path) -> bool {
    let Some(name) = ca_key.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return false;
    };
    let dir = ca_key.parent().unwrap_or(Path::new(""));
    let in_data_dir = crate::server::same_place(dir, data_dir);
    // (also the other files the services write or read there)
    let written = [
        "revoked-clients.json",
        "revoked-clients.json.lock",
        "oauth.crt",
        "oauth.key",
        "dh.pem",
    ];
    if written
        .iter()
        .any(|other| crate::server::same_place(ca_key, &data_dir.join(other)))
    {
        return true;
    }
    ["ca.crt", "server.crt", "server.key", "ta.key"]
        .iter()
        .any(|other| {
            crate::server::same_place(ca_key, &data_dir.join(other))
                || in_data_dir
                    && (name == format!("{other}.new")
                        || name == format!("{other}.corevpn-old")
                        || name.starts_with(&format!(".{other}.new.")))
        })
}

/// Refuses the new PKI's files (`ca_key` and `data_dir`'s certificates and
/// keys) before anything is made: a leftover backup that is not its file
/// (a run killed between its renames) may be the only copy of an old file,
/// and a staged file beside it the only copy of a new one; and every
/// destination must take a rename (absent, a link, or a regular file, not
/// e.g. a directory)
pub fn check_pki_destinations(data_dir: &Path, ca_key: &Path) -> Result<()> {
    use std::fs;
    // (the key's directory in the data directory: never a link, nor
    // another user's)
    check_key_dir_in_data_dir(ca_key, data_dir)?;
    for path in [
        ca_key.to_path_buf(),
        data_dir.join("ca.crt"),
        data_dir.join("server.crt"),
        data_dir.join("server.key"),
        data_dir.join("ta.key"),
    ] {
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(".corevpn-old");
        let backup = path.with_file_name(name);
        if fs::symlink_metadata(&backup).is_ok() && !same_file(&path, &backup) {
            return Err(std::io::Error::other(format!(
                "{} exists (left by an interrupted setup?) and may be the only copy \
                 of an old file, as a .new file beside the PKI files may be of a new \
                 one: put the right files in place, move the others away, then run \
                 setup again",
                backup.display()
            ))
            .into());
        }
        if let Ok(m) = fs::symlink_metadata(&path) {
            if !m.is_file() && !m.file_type().is_symlink() {
                return Err(std::io::Error::other(format!(
                    "{} is not a regular file: nothing was replaced",
                    path.display()
                ))
                .into());
            }
        }
    }
    Ok(())
}

/// Like [`initialize_pki`], with the CA's private key written to `ca_key`
/// (e.g. outside the VPN server's reach; see `security.ca_key`). A new
/// key file is given its directory's owner. That directory must exist
/// (unless it is `data_dir`): created here it would be the caller's, e.g.
/// root's, and the user that issues certificates could not read the key.
pub fn initialize_pki_with_ca_key(
    data_dir: &Path,
    ca_key: &Path,
    server_cn: &str,
    organization: &str,
) -> Result<(CertificateAuthority, String)> {
    use std::fs;

    if clashes_with_pki_file(ca_key, data_dir) {
        return Err(ConfigError::ValidationError(format!(
            "The CA key cannot be {}, another PKI file (or its staged or backup \
             copy): name another place (e.g. ca.key, or /var/lib/corevpn-ca/ca.key)",
            ca_key.display()
        )));
    }
    // (checked before the data directory is made, so a refusal leaves
    // nothing; the data directory itself is made here, and a key directory
    // directly in it, below)
    if let Some(dir) = ca_key.parent().filter(|d| !d.as_os_str().is_empty()) {
        if !key_dir_made_with(dir, data_dir) && !dir.is_dir() {
            return Err(ConfigError::ValidationError(format!(
                "The CA key's directory {} does not exist: create it, owned by the \
                 user that issues certificates (e.g. the web UI's) and mode 0700",
                dir.display()
            )));
        }
    }
    check_pki_destinations(data_dir, ca_key)?;
    fs::create_dir_all(data_dir)?;
    // A key directory under the data directory, made here, is private and
    // the writer's (root's, when setup runs as root): never the data
    // directory's owner's, the server's user, which the key is kept from
    if let Some(dir) = ca_key
        .parent()
        .filter(|d| key_dir_made_with(d, data_dir) && !d.is_dir())
    {
        make_key_dir(dir, data_dir)?;
    }
    // (made here or found: never a link, nor another user's)
    check_key_dir_in_data_dir(ca_key, data_dir)?;

    // Generate CA
    let ca = CertificateAuthority::new(
        &format!("{} CA", organization),
        organization,
        3650, // 10 years
    )
    .map_err(|e| ConfigError::ValidationError(e.to_string()))?;

    // Generate server certificate
    let mut server_cert = ca
        .issue_server_certificate(
            server_cn,
            &[server_cn.to_string()],
            &[],
            365, // 1 year
        )
        .map_err(|e| ConfigError::ValidationError(e.to_string()))?;

    // Generate tls-auth key
    let ta_key_bytes = zeroize::Zeroizing::new(corevpn_crypto::cert::generate_static_key());
    // (returned to the caller, as the PEM text it uses)
    let ta_key = corevpn_crypto::cert::format_static_key(&ta_key_bytes);

    // Write every file under a staging name first (the CA key, which may
    // live elsewhere, first of all), and rename them into place only once
    // all are written: a failure while writing (e.g. a full disk or an
    // unwritable directory: both must take new files) leaves the old PKI
    // whole. Only the renames, which do not fail on a sound filesystem,
    // could still leave a mix. Each staged file takes the owner of the file
    // it replaces (else its directory's). Keys are readable by their owner
    // only (the server shares ta.key with the corevpn group itself).
    // (private keys wiped from memory once written)
    let ca_key_pem = zeroize::Zeroizing::new(ca.private_key_pem());
    let server_key_pem = zeroize::Zeroizing::new(std::mem::take(&mut server_cert.key_pem));
    let files: [(std::path::PathBuf, &[u8], u32); 5] = [
        (ca_key.to_path_buf(), ca_key_pem.as_bytes(), 0o600),
        (
            data_dir.join("ca.crt"),
            ca.certificate_pem().as_bytes(),
            0o644,
        ),
        (
            data_dir.join("server.crt"),
            server_cert.cert_pem.as_bytes(),
            0o644,
        ),
        (
            data_dir.join("server.key"),
            server_key_pem.as_bytes(),
            0o600,
        ),
        (data_dir.join("ta.key"), ta_key.as_bytes(), 0o600),
    ];
    let staged = |path: &Path| {
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(".new");
        path.with_file_name(name)
    };
    let remove_staged = |paths: &[(std::path::PathBuf, &[u8], u32)]| {
        for (path, _, _) in paths {
            let _ = fs::remove_file(staged(path));
        }
    };
    // Put in place in this order: the CA certificate just before its key,
    // which goes last
    const ORDER: [usize; 5] = [2, 3, 4, 1, 0];
    let backup = |path: &Path| {
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(".corevpn-old");
        path.with_file_name(name)
    };
    for (i, (path, content, mode)) in files.iter().enumerate() {
        let stage = staged(path);
        // Never written through a FIFO or device at the staging name (it is
        // replaced like any file), a leftover is removed first, and only a
        // regular file is renamed into place
        // (a leftover that cannot be removed fails here, rather than being
        // rewritten in place and renamed over a file)
        // (a leftover that is not a file or link, e.g. a directory, stops
        // here whatever the error: macOS gives EPERM for one unlink refuses,
        // which would otherwise read as a directory this user cannot write)
        let removed = match fs::remove_file(&stage) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                if fs::symlink_metadata(&stage)
                    .is_ok_and(|m| !m.is_file() && !m.file_type().is_symlink())
                {
                    remove_staged(&files[..i]);
                    return Err(std::io::Error::other(format!(
                        "{} (left by an interrupted setup?) is not a regular file and \
                         cannot be removed ({e}): nothing was replaced",
                        stage.display()
                    ))
                    .into());
                }
                Err(e)
            }
            _ => Ok(()),
        };
        let written = removed
            // (the CA key never goes from root to the directory's owner
            // anywhere in the server's data directory, e.g. keys/ca.key,
            // whose owner is the server's user; elsewhere, e.g. the web
            // UI's own directory, it does)
            .and_then(|()| {
                let yields = i != 0 || !in_data_dir(path, data_dir);
                write_file_atomically(&stage, content, *mode, Some((path, yields)), true, false)
            })
            .and_then(|()| {
                if fs::symlink_metadata(&stage)?.file_type().is_file() {
                    Ok(())
                } else {
                    Err(std::io::Error::other(format!(
                        "{} is not a regular file",
                        stage.display()
                    )))
                }
            });
        if let Err(e) = written {
            remove_staged(&files[..=i]);
            // A directory this user cannot write, holding files it can (as
            // `setup` could rewrite before staging): rewritten in place, one
            // by one, never through a link, only once every one of them is
            // known to open for writing, and the CA key last; each old one
            // is read first, and all are put back if one rewrite fails (a
            // truncated CA key would otherwise be the only one left)
            // (the CA key in the data directory only if it is the writer's
            // already: rewritten in place it keeps its owner, which the
            // staged path never lets be the server's user)
            let rewritable = files.iter().enumerate().all(|(i, (path, _, _))| {
                can_rewrite(path) && (i != 0 || !in_data_dir(path, data_dir) || writers(path))
            });
            if e.kind() == std::io::ErrorKind::PermissionDenied && rewritable {
                let mut old = Vec::new();
                for (path, _, _) in &files {
                    let content = read_old_file(path).map_err(|read| {
                        std::io::Error::new(
                            read.kind(),
                            format!(
                                "{}: {e}; and {} cannot be read to keep while it is \
                                 rewritten in place ({read}): nothing was changed",
                                data_dir.display(),
                                path.display()
                            ),
                        )
                    })?;
                    old.push(content);
                }
                for (done, i) in ORDER.iter().enumerate() {
                    let (path, content, mode) = &files[*i];
                    if let Err(e) = rewrite_in_place(path, content, *mode) {
                        let mut lost = Vec::new();
                        for j in ORDER[..=done].iter().rev() {
                            let (path, _, _) = &files[*j];
                            let (content, mode) = &old[*j];
                            if rewrite_in_place(path, content, *mode).is_err() {
                                lost.push(path.display().to_string());
                            }
                        }
                        if lost.is_empty() {
                            return Err(e.into());
                        }
                        return Err(std::io::Error::new(
                            e.kind(),
                            format!(
                                "{e}; and {} could not be put back: restore them from a backup",
                                lost.join(", ")
                            ),
                        )
                        .into());
                    }
                }
                return Ok((ca, ta_key));
            }
            return Err(e.into());
        }
    }
    // Every destination must take a rename (absent, or a regular file, not
    // e.g. a directory the server planted) before any is made
    // (a link is replaced like a file: the rename takes the link's place)
    for (path, _, _) in &files {
        match fs::symlink_metadata(path) {
            Ok(m) if !m.is_file() && !m.file_type().is_symlink() => {
                remove_staged(&files);
                return Err(std::io::Error::other(format!(
                    "{} is not a regular file: nothing was replaced",
                    path.display()
                ))
                .into());
            }
            _ => {}
        }
    }
    // The old files are kept (hard links) until all new ones are in place:
    // a rename that fails anyway puts every replaced one back, so the CA
    // key never ends up beside another CA's certificate
    let mut existed = [false; 5];
    let mut backed = [false; 5];
    // (an old file that can be neither linked nor read, e.g. a root-only key
    // an older root-run setup left for a non-root run, is moved aside
    // instead: it must be put back, never removed, if the run stops)
    let mut moved = [false; 5];
    let undo = |moved: &[bool; 5], upto: usize| {
        for (j, (path, _, _)) in files[..upto].iter().enumerate() {
            if moved[j] {
                let _ = restore_backup(&backup(path), path);
            } else {
                let _ = fs::remove_file(backup(path));
            }
        }
    };
    for (i, (path, _, _)) in files.iter().enumerate() {
        // A leftover backup is removed only if it is this very file (a hard
        // link an interrupted setup left); anything else there may be the
        // only copy of an old file, e.g. a replaced CA key: refused
        if fs::symlink_metadata(backup(path)).is_ok() {
            if same_file(path, &backup(path)) {
                let _ = fs::remove_file(backup(path));
            } else {
                remove_staged(&files);
                undo(&moved, i);
                return Err(std::io::Error::other(format!(
                    "{} exists (left by an interrupted setup?) and may be the only \
                     copy of an old file: move it away, then run setup again",
                    backup(path).display()
                ))
                .into());
            }
        }
        existed[i] = fs::symlink_metadata(path).is_ok();
        backed[i] = existed[i] && keep_copy(path, &backup(path)).is_ok();
        if existed[i] && !backed[i] && move_aside(path, &backup(path)).is_ok() {
            moved[i] = true;
            backed[i] = true;
        }
        if existed[i] && !backed[i] {
            // (no way to put it back if a later rename failed)
            remove_staged(&files);
            undo(&moved, i);
            return Err(std::io::Error::other(format!(
                "could not keep a copy of {} while replacing it ({} is in the \
                 way?): nothing was replaced",
                path.display(),
                backup(path).display()
            ))
            .into());
        }
    }
    let remove_backups = || {
        for (path, _, _) in &files {
            let _ = fs::remove_file(backup(path));
        }
    };
    for (n, &i) in ORDER.iter().enumerate() {
        let path = &files[i].0;
        if let Err(e) = rename_into_place(&staged(path), path) {
            let mut lost = Vec::new();
            for &j in ORDER[..n].iter().rev() {
                let path = &files[j].0;
                let restored = if backed[j] {
                    restore_backup(&backup(path), path)
                } else if !existed[j] {
                    fs::remove_file(path)
                } else {
                    Err(std::io::Error::other("no copy of the old file"))
                };
                if restored.is_err() {
                    lost.push(j);
                }
            }
            remove_staged(&files);
            // (old files moved aside and not yet replaced go back too)
            for &j in &ORDER[n..] {
                if moved[j] && restore_backup(&backup(&files[j].0), &files[j].0).is_err() {
                    lost.push(j);
                }
            }
            // (the backups of files that could not be put back stay: they
            // are the only copies of the old ones)
            let mut kept = Vec::new();
            for (j, (path, _, _)) in files.iter().enumerate() {
                if moved[j] && !lost.contains(&j) {
                    continue;
                }
                if lost.contains(&j) && !existed[j] {
                    // (new, with no old copy to point to)
                    kept.push(format!(
                        "{} (new, and could not be removed)",
                        path.display()
                    ));
                } else if lost.contains(&j) {
                    kept.push(format!(
                        "{} (in {})",
                        path.display(),
                        backup(path).display()
                    ));
                } else {
                    let _ = fs::remove_file(backup(path));
                }
            }
            if kept.is_empty() {
                return Err(e.into());
            }
            return Err(std::io::Error::other(format!(
                "{e}; could not put back the old {}: the PKI is mixed; put those \
                 back by hand (or run setup again)",
                kept.join(", ")
            ))
            .into());
        }
    }
    remove_backups();
    // Make the renames durable (the data directory and the CA key's)
    #[cfg(unix)]
    for dir in [Some(data_dir), ca_key.parent()].into_iter().flatten() {
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }

    Ok((ca, ta_key))
}

#[cfg(test)]
thread_local! {
    /// A file name whose rename into place fails, to test the rollback
    static FAIL_RENAME: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
    /// A file name whose old copy cannot be put back, to test what is kept
    static FAIL_RESTORE: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
    /// Whether hard links fail, as on filesystems without them
    static NO_HARD_LINKS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Whether no copy can be kept at all, as of a file this user cannot read
    static NO_COPIES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// A file name whose in-place rewrite fails once, truncated, as on a
    /// full disk
    static FAIL_REWRITE: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
    /// A file name whose in-place rewrite fails once, half written, as on
    /// a disk filling while it is written
    static FAIL_GROWING: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
    /// Whether putting a failed in-place rewrite's old text back fails too
    static FAIL_PUT_BACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Whether cutting an in-place rewrite to its new text fails
    static FAIL_CUT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Whether a `ca.key` is taken as another user's
    static OTHERS_CA_KEY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The contents and mode of `path`, a file about to be rewritten in place,
/// to put back (never through a link: `rewrite_in_place` refuses one too)
fn read_old_file(path: &Path) -> std::io::Result<(zeroize::Zeroizing<Vec<u8>>, u32)> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{}: not a regular file", path.display()),
        ));
    }
    let mode = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.metadata()?.permissions().mode() & 0o7777
        }
        #[cfg(not(unix))]
        {
            0o600
        }
    };
    // (the CA key among them: read into wiped buffers only; a PKI file is
    // never near this size)
    let content = read_secret_bytes(file, path, 16 << 20)?;
    Ok((content, mode))
}

/// Moves `path` aside to `to`, for an old file no copy of can be kept
fn move_aside(path: &Path, to: &Path) -> std::io::Result<()> {
    if std::fs::symlink_metadata(to).is_ok() {
        return Err(std::io::Error::other(format!(
            "{} is in the way",
            to.display()
        )));
    }
    std::fs::rename(path, to)
}

/// Keep a copy of `path` (a file or link) at `copy`, to put back: a hard
/// link, else (no hard links here, e.g. vfat or some network mounts) a
/// private copy with its mode and owner, or for a link the link itself
fn keep_copy(path: &Path, copy: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if NO_COPIES.get() {
        return Err(std::io::Error::other("no copies"));
    }
    #[cfg(test)]
    let linked = if NO_HARD_LINKS.get() {
        Err(std::io::Error::other("no hard links"))
    } else {
        std::fs::hard_link(path, copy)
    };
    #[cfg(not(test))]
    let linked = std::fs::hard_link(path, copy);
    let Err(e) = linked else {
        return Ok(());
    };
    if e.kind() == std::io::ErrorKind::AlreadyExists {
        return Err(e);
    }
    let meta = std::fs::symlink_metadata(path)?;
    #[cfg(unix)]
    if meta.file_type().is_symlink() {
        return std::os::unix::fs::symlink(std::fs::read_link(path)?, copy);
    }
    // Read only the file looked at: never through a link or FIFO swapped in
    // since (the directory's owner could, to have root copy another file)
    let mut source = std::fs::OpenOptions::new();
    source.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        source.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let mut from = source.open(path)?;
    let opened = from.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !opened.is_file() || opened.dev() != meta.dev() || opened.ino() != meta.ino() {
            return Err(std::io::Error::other(format!(
                "{} changed while being copied",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    if !opened.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut out = options.open(copy)?;
    let copied = (|| {
        std::io::copy(&mut from, &mut out)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // (not permitted unless root, which is when it matters)
            let _ = std::os::unix::fs::fchown(&out, Some(meta.uid()), Some(meta.gid()));
        }
        out.set_permissions(meta.permissions())?;
        out.sync_all()
    })();
    if copied.is_err() {
        let _ = std::fs::remove_file(copy);
    }
    copied
}

fn restore_backup(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if FAIL_RESTORE
        .get()
        .is_some_and(|name| to.file_name() == Some(name.as_ref()))
    {
        return Err(std::io::Error::other("injected restore failure"));
    }
    std::fs::rename(from, to)
}

fn rename_into_place(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if FAIL_RENAME
        .get()
        .is_some_and(|name| to.file_name() == Some(name.as_ref()))
    {
        return Err(std::io::Error::other("injected rename failure"));
    }
    std::fs::rename(from, to)
}

/// Whether `dir`, a CA key's directory, is one setup makes with `data_dir`:
/// a directory directly in it (never through `..`, which could lead out of
/// it). Any other must exist already.
pub fn key_dir_made_with(dir: &Path, data_dir: &Path) -> bool {
    // (compared resolved: e.g. an absolute spelling of a relative data_dir)
    use crate::server::same_place;
    same_place(dir, data_dir)
        || dir.file_name().is_some_and(|n| n != "..")
            && dir.parent().is_some_and(|p| same_place(p, data_dir))
}

/// Makes `dir`, directly in `data_dir`, private (0700) and the writer's:
/// never `data_dir`'s owner's, the server's user, which the CA key in it
/// is kept from. The data directory's owner may write it, so the new
/// directory is changed only through a handle to it: never through a link
/// put there since.
fn make_key_dir(dir: &Path, data_dir: &Path) -> std::io::Result<()> {
    if dir == data_dir {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
        // (fails if anything is there already, e.g. a link)
        std::fs::DirBuilder::new().mode(0o700).create(dir)?;
        let handle = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(dir)?;
        // (a directory swapped in since, e.g. by the data directory's owner,
        // the server's user, is not the writer's: refused, never a place
        // for the CA key)
        let made = handle.metadata()?;
        if !made.is_dir() || made.uid() != nix::unistd::geteuid().as_raw() {
            return Err(std::io::Error::other(format!(
                "{} changed while being made",
                dir.display()
            )));
        }
        handle.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        let _ = data_dir;
        std::fs::create_dir(dir)?;
    }
    Ok(())
}

/// Whether two paths name one file (the same device and inode)
fn same_file(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match (std::fs::symlink_metadata(a), std::fs::symlink_metadata(b)) {
            (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
            _ => false,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        false
    }
}

/// Whether `path` is owned by this user, as a file rewritten in place keeps
/// its owner
fn writers(path: &Path) -> bool {
    #[cfg(test)]
    if OTHERS_CA_KEY.get() && path.ends_with("ca.key") {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path).is_ok_and(|m| m.uid() == nix::unistd::geteuid().as_raw())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        true
    }
}

/// Whether `path` is a regular file this user can open for writing (not
/// through a link), without changing it
fn can_rewrite(path: &Path) -> bool {
    let mut options = std::fs::OpenOptions::new();
    // (read too, as rewrite_in_place opens it, to keep the old text)
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    // (and this user's own, or root: only then can its mode be set, e.g. a
    // key's 0600; a file another user owns would fail at that first, and
    // could keep a key readable by its group)
    options
        .open(path)
        .and_then(|f| f.metadata())
        .is_ok_and(|m| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let me = nix::unistd::geteuid();
                m.is_file() && (me.is_root() || m.uid() == me.as_raw())
            }
            #[cfg(not(unix))]
            {
                m.is_file()
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[cfg(unix)]
    #[test]
    fn a_file_this_user_cannot_read_is_not_rewritten_in_place() {
        use std::os::unix::fs::PermissionsExt;
        if nix::unistd::geteuid().is_root() {
            // (root reads it whatever its mode)
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "old = 1\n").unwrap();
        assert!(can_rewrite(&path));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o200)).unwrap();
        assert!(!can_rewrite(&path));
    }

    #[test]
    fn a_rewrite_in_place_that_fails_partway_leaves_the_old_text() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "old = 1\n").unwrap();
        FAIL_GROWING.set(Some("config.toml"));
        let new = "new = \"a much longer text than the old one\"\n";
        assert!(rewrite_in_place(&path, new.as_bytes(), 0o600).is_err());
        FAIL_GROWING.set(None);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old = 1\n");
        // (and its old mode, never the tighter one asked for)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
            FAIL_GROWING.set(Some("config.toml"));
            assert!(rewrite_in_place(&path, b"new = 2\n", 0o600).is_err());
            FAIL_GROWING.set(None);
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o640);
            // (its old text not put back either: its mode is all the same)
            FAIL_GROWING.set(Some("config.toml"));
            FAIL_PUT_BACK.set(true);
            assert!(rewrite_in_place(&path, b"new = 2\n", 0o600).is_err());
            FAIL_PUT_BACK.set(false);
            FAIL_GROWING.set(None);
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o640);
            std::fs::write(&path, "old = 1\n").unwrap();
            // (nor when cutting it to the new text fails)
            FAIL_CUT.set(true);
            assert!(rewrite_in_place(&path, b"new\n", 0o600).is_err());
            FAIL_CUT.set(false);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "old = 1\n");
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o640);
        }
        // (shorter text too)
        std::fs::write(&path, "old = \"a longer old text than the new\"\n").unwrap();
        FAIL_GROWING.set(Some("config.toml"));
        assert!(rewrite_in_place(&path, b"new = 2\n", 0o600).is_err());
        FAIL_GROWING.set(None);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "old = \"a longer old text than the new\"\n"
        );
    }

    #[test]
    fn a_rewrite_in_place_leaves_exactly_the_new_text() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("client.ovpn");
        // (one older text longer than a padding chunk too)
        let long = "x".repeat(20_000);
        for (old, new) in [
            ("a much longer old config\n", "short\n"),
            ("old\n", "a longer new one\n"),
            (long.as_str(), "short\n"),
        ] {
            std::fs::write(&path, old).unwrap();
            rewrite_in_place(&path, new.as_bytes(), 0o600).unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), new);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_leftover_backup_refuses_before_any_directory_is_made() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("ta.key.corevpn-old"), "old").unwrap();
        let key = data.join("keys").join("ca.key");
        assert!(initialize_pki_with_ca_key(&data, &key, "vpn.example.com", "Org").is_err());
        assert!(!data.join("keys").exists());
    }

    #[cfg(unix)]
    #[test]
    fn the_ca_key_can_live_apart_from_the_data_directory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        let ca_key = dir.path().join("ca").join("ca.key");
        // Its directory is not created (it would be the caller's)
        assert!(initialize_pki_with_ca_key(&data, &ca_key, "vpn.example.com", "Org").is_err());
        assert!(!ca_key.parent().unwrap().exists());
        std::fs::create_dir(ca_key.parent().unwrap()).unwrap();
        initialize_pki_with_ca_key(&data, &ca_key, "vpn.example.com", "Test Org").unwrap();
        assert!(ca_key.exists());
        assert!(
            !data.join("ca.key").exists(),
            "not in the server's directory"
        );
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&ca_key), 0o600);
        assert_eq!(mode(&data.join("server.key")), 0o600);
        assert_eq!(mode(&data.join("ta.key")), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_at_a_staging_name_is_never_written_through() {
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir(&data).unwrap();
        let fifo = data.join("ca.crt.new");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if !made.is_ok_and(|s| s.success()) {
            return; // no mkfifo here
        }
        // (writing through it would block: nothing reads it)
        initialize_pki(&data, "vpn.example.com", "Org").unwrap();
        assert!(
            std::fs::symlink_metadata(data.join("ca.crt"))
                .unwrap()
                .is_file()
        );
        assert!(!fifo.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_is_replaced_not_written_through_when_devices_are_off() {
        let dir = tempdir().unwrap();
        let fifo = dir.path().join("x.new");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if !made.is_ok_and(|s| s.success()) {
            return; // no mkfifo here
        }
        // (writing through it would block: nothing reads it)
        write_file_atomically(&fifo, b"secret", 0o600, None, true, false).unwrap();
        assert!(std::fs::symlink_metadata(&fifo).unwrap().is_file());
        assert_eq!(std::fs::read(&fifo).unwrap(), b"secret");
    }

    #[test]
    fn only_regular_files_are_read_and_only_so_much() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("ca.crt");
        std::fs::write(&file, "0123456789").unwrap();
        assert_eq!(read_regular_file(&file, 10).unwrap(), "0123456789");
        let too_large = read_regular_file(&file, 9).unwrap_err();
        assert!(
            too_large.to_string().contains("larger than 9"),
            "{too_large}"
        );
        assert!(read_regular_file(dir.path(), 4).is_err(), "a directory");
        #[cfg(unix)]
        {
            let fifo = dir.path().join("fifo");
            let made = std::process::Command::new("mkfifo").arg(&fifo).status();
            if made.is_ok_and(|s| s.success()) {
                // (a blocking open would hang: nothing writes to it)
                assert!(read_regular_file(&fifo, 4).is_err());
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn only_this_users_own_ca_key_is_rewritten_in_place() {
        // (one of this user's: kept as its own; root's, here another
        // user's: never, as it would keep that owner)
        let dir = tempfile::tempdir().unwrap();
        let mine = dir.path().join("ca.key");
        std::fs::write(&mine, "k").unwrap();
        assert!(writers(&mine));
        if !nix::unistd::geteuid().is_root() {
            assert!(!writers(Path::new("/")));
        }
        assert!(!writers(&dir.path().join("missing")));
    }

    #[cfg(unix)]
    #[test]
    fn a_pki_in_a_read_only_directory_is_rewritten_in_place() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir(&data).unwrap();
        initialize_pki(&data, "old.example.com", "Test Org").unwrap();
        let old_crt = std::fs::read_to_string(data.join("ca.crt")).unwrap();
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o555)).unwrap();
        // (root writes anyway: nothing to test)
        let probe = data.join("probe");
        if std::fs::write(&probe, "").is_ok() {
            let _ = std::fs::remove_file(&probe);
            std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        // (a CA key another user owns: never rewritten in place, which
        // would leave it that user's; nothing is changed)
        let old_key = std::fs::read(data.join("ca.key")).unwrap();
        OTHERS_CA_KEY.set(true);
        let refused = initialize_pki(&data, "new.example.com", "Test Org");
        OTHERS_CA_KEY.set(false);
        assert!(refused.is_err());
        assert_eq!(
            std::fs::read_to_string(data.join("ca.crt")).unwrap(),
            old_crt
        );
        assert_eq!(std::fs::read(data.join("ca.key")).unwrap(), old_key);
        let made = initialize_pki(&data, "new.example.com", "Test Org");
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o755)).unwrap();
        made.unwrap();
        assert_ne!(
            std::fs::read_to_string(data.join("ca.crt")).unwrap(),
            old_crt
        );
        let mode = std::fs::metadata(data.join("ca.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn a_file_over_the_limit_is_larger_even_cut_inside_a_character() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("f");
        // ("é" is two bytes: the limit + 1 cut falls inside one)
        std::fs::write(&path, "aé").unwrap();
        let e = read_regular_file(&path, 1).unwrap_err();
        assert!(e.to_string().contains("larger"), "{e}");
        std::fs::write(&path, [0xffu8]).unwrap();
        let e = read_regular_file(&path, 4).unwrap_err();
        assert!(e.to_string().contains("not text"), "{e}");
        std::fs::write(&path, "aé").unwrap();
        assert_eq!(read_regular_file(&path, 3).unwrap(), "aé");
    }

    #[cfg(unix)]
    #[test]
    fn an_old_file_is_never_read_through_a_link() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("secret"), "s").unwrap();
        std::os::unix::fs::symlink(dir.path().join("secret"), dir.path().join("ca.key")).unwrap();
        assert!(read_old_file(&dir.path().join("ca.key")).is_err());
        std::fs::write(dir.path().join("ca.crt"), "c").unwrap();
        assert_eq!(
            &**read_old_file(&dir.path().join("ca.crt")).unwrap().0,
            b"c"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_rewrite_in_place_puts_every_old_file_back() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir(&data).unwrap();
        initialize_pki(&data, "old.example.com", "Test Org").unwrap();
        let names = ["ca.crt", "ca.key", "server.crt", "server.key", "ta.key"];
        let before: Vec<_> = names
            .iter()
            .map(|n| std::fs::read(data.join(n)).unwrap())
            .collect();
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o555)).unwrap();
        let probe = data.join("probe");
        if std::fs::write(&probe, "").is_ok() {
            let _ = std::fs::remove_file(&probe);
            std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        FAIL_REWRITE.set(Some("ca.key"));
        let made = initialize_pki(&data, "new.example.com", "Test Org");
        FAIL_REWRITE.set(None);
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(made.is_err());
        let after: Vec<_> = names
            .iter()
            .map(|n| std::fs::read(data.join(n)).unwrap())
            .collect();
        assert_eq!(before, after);
    }

    #[cfg(unix)]
    #[test]
    fn a_leftover_staged_file_never_splits_the_ca_key_from_its_certificate() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        let keys = dir.path().join("ca");
        std::fs::create_dir(&data).unwrap();
        std::fs::create_dir(&keys).unwrap();
        let key = keys.join("ca.key");
        initialize_pki_with_ca_key(&data, &key, "old.example.com", "Test Org").unwrap();
        // (left by an interrupted run, writable, in a directory that is not)
        for name in [
            "ca.crt.new",
            "server.crt.new",
            "server.key.new",
            "ta.key.new",
        ] {
            std::fs::write(data.join(name), "stale").unwrap();
        }
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o555)).unwrap();
        let probe = data.join("probe");
        if std::fs::write(&probe, "").is_ok() {
            let _ = std::fs::remove_file(&probe);
            std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        let made = initialize_pki_with_ca_key(&data, &key, "new.example.com", "Test Org");
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o755)).unwrap();
        made.unwrap();
        let crt = std::fs::read_to_string(data.join("ca.crt")).unwrap();
        let key = std::fs::read_to_string(&key).unwrap();
        corevpn_crypto::CertificateAuthority::from_pem(&crt, &key).unwrap();
    }

    #[test]
    fn a_rename_that_fails_puts_the_old_pki_back() {
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        let keys = dir.path().join("ca");
        std::fs::create_dir(&data).unwrap();
        std::fs::create_dir(&keys).unwrap();
        let key = keys.join("ca.key");
        initialize_pki_with_ca_key(&data, &key, "old.example.com", "Test Org").unwrap();
        let old: Vec<String> = ["ca.crt", "server.crt", "server.key", "ta.key"]
            .iter()
            .map(|n| std::fs::read_to_string(data.join(n)).unwrap())
            .collect();
        let old_key = std::fs::read_to_string(&key).unwrap();
        FAIL_RENAME.set(Some("ca.key"));
        let made = initialize_pki_with_ca_key(&data, &key, "new.example.com", "Test Org");
        FAIL_RENAME.set(None);
        assert!(made.is_err());
        for (n, old) in ["ca.crt", "server.crt", "server.key", "ta.key"]
            .iter()
            .zip(&old)
        {
            assert_eq!(&std::fs::read_to_string(data.join(n)).unwrap(), old, "{n}");
        }
        assert_eq!(std::fs::read_to_string(&key).unwrap(), old_key);
        let mut left: Vec<_> = std::fs::read_dir(&data)
            .unwrap()
            .chain(std::fs::read_dir(&keys).unwrap())
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".new") || n.ends_with(".corevpn-old"))
            .collect();
        left.sort();
        assert!(left.is_empty(), "{left:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_rewritten_leaves_the_whole_pki_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        let keys = dir.path().join("ca");
        std::fs::create_dir(&data).unwrap();
        std::fs::create_dir(&keys).unwrap();
        let key = keys.join("ca.key");
        initialize_pki_with_ca_key(&data, &key, "old.example.com", "Test Org").unwrap();
        let old_crt = std::fs::read_to_string(data.join("ca.crt")).unwrap();
        let old_server = std::fs::read_to_string(data.join("server.crt")).unwrap();
        let old_key = std::fs::read_to_string(&key).unwrap();
        std::fs::set_permissions(data.join("ta.key"), std::fs::Permissions::from_mode(0o400))
            .unwrap();
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o555)).unwrap();
        let probe = data.join("probe");
        if std::fs::write(&probe, "").is_ok() {
            let _ = std::fs::remove_file(&probe);
            std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        let made = initialize_pki_with_ca_key(&data, &key, "new.example.com", "Test Org");
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(made.is_err());
        assert_eq!(
            std::fs::read_to_string(data.join("ca.crt")).unwrap(),
            old_crt
        );
        assert_eq!(
            std::fs::read_to_string(data.join("server.crt")).unwrap(),
            old_server
        );
        assert_eq!(std::fs::read_to_string(&key).unwrap(), old_key);
    }

    #[test]
    fn without_hard_links_the_old_pki_is_kept_as_a_copy() {
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir(&data).unwrap();
        initialize_pki(&data, "old.example.com", "Test Org").unwrap();
        let old_crt = std::fs::read_to_string(data.join("ca.crt")).unwrap();
        let old_key = std::fs::read_to_string(data.join("ca.key")).unwrap();
        NO_HARD_LINKS.set(true);
        FAIL_RENAME.set(Some("ca.key"));
        let failed = initialize_pki(&data, "new.example.com", "Test Org");
        FAIL_RENAME.set(None);
        // The failed run put the old PKI back from its copies
        let crt_after = std::fs::read_to_string(data.join("ca.crt")).unwrap();
        let key_after = std::fs::read_to_string(data.join("ca.key")).unwrap();
        let made = initialize_pki(&data, "new.example.com", "Test Org");
        NO_HARD_LINKS.set(false);
        assert!(failed.is_err());
        assert_eq!(crt_after, old_crt);
        assert_eq!(key_after, old_key);
        made.unwrap();
        assert_ne!(
            std::fs::read_to_string(data.join("ca.crt")).unwrap(),
            old_crt
        );
    }

    #[test]
    fn a_run_killed_between_renames_is_never_cleaned_up_blindly() {
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir(&data).unwrap();
        initialize_pki(&data, "old.example.com", "Test Org").unwrap();
        // (ca.crt renamed into place, ca.key not yet: its new key staged)
        std::fs::write(data.join("ca.crt.corevpn-old"), "old cert").unwrap();
        std::fs::write(data.join("ca.key.new"), "the new CA's key").unwrap();
        assert!(initialize_pki(&data, "new.example.com", "Test Org").is_err());
        assert_eq!(
            std::fs::read_to_string(data.join("ca.key.new")).unwrap(),
            "the new CA's key"
        );
    }

    #[test]
    fn an_old_file_no_copy_can_be_kept_of_is_moved_aside_and_put_back() {
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir(&data).unwrap();
        initialize_pki(&data, "old.example.com", "Test Org").unwrap();
        let old_crt = std::fs::read_to_string(data.join("ca.crt")).unwrap();
        let old_ta = std::fs::read_to_string(data.join("ta.key")).unwrap();
        NO_COPIES.set(true);
        FAIL_RENAME.set(Some("ca.key"));
        let failed = initialize_pki(&data, "new.example.com", "Test Org");
        FAIL_RENAME.set(None);
        // (every old file back, also those not yet replaced)
        let crt_after = std::fs::read_to_string(data.join("ca.crt")).unwrap();
        let ta_after = std::fs::read_to_string(data.join("ta.key")).unwrap();
        let made = initialize_pki(&data, "new.example.com", "Test Org");
        NO_COPIES.set(false);
        assert!(failed.is_err());
        assert_eq!(crt_after, old_crt);
        assert_eq!(ta_after, old_ta);
        made.unwrap();
        assert_ne!(
            std::fs::read_to_string(data.join("ca.crt")).unwrap(),
            old_crt
        );
        for name in ["ca.crt", "ca.key", "server.crt", "server.key", "ta.key"] {
            assert!(!data.join(format!("{name}.corevpn-old")).exists(), "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_copy_is_only_ever_of_a_regular_file() {
        let dir = tempdir().unwrap();
        let fifo = dir.path().join("ca.crt");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if !made.is_ok_and(|s| s.success()) {
            return;
        }
        NO_HARD_LINKS.set(true);
        // (never read: it would hang, or copy what a writer sends)
        let copied = keep_copy(&fifo, &dir.path().join("copy"));
        NO_HARD_LINKS.set(false);
        assert!(copied.is_err());
        assert!(!dir.path().join("copy").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_at_a_pki_name_is_replaced() {
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir(&data).unwrap();
        initialize_pki(&data, "old.example.com", "Test Org").unwrap();
        std::fs::remove_file(data.join("ta.key")).unwrap();
        std::os::unix::fs::symlink("/nonexistent", data.join("ta.key")).unwrap();
        initialize_pki(&data, "new.example.com", "Test Org").unwrap();
        assert!(
            std::fs::symlink_metadata(data.join("ta.key"))
                .unwrap()
                .is_file()
        );
    }

    #[test]
    fn an_old_file_that_cannot_be_put_back_keeps_its_copy() {
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir(&data).unwrap();
        initialize_pki(&data, "old.example.com", "Test Org").unwrap();
        let old_crt = std::fs::read_to_string(data.join("ca.crt")).unwrap();
        FAIL_RENAME.set(Some("ca.key"));
        FAIL_RESTORE.set(Some("ca.crt"));
        let made = initialize_pki(&data, "new.example.com", "Test Org");
        FAIL_RENAME.set(None);
        FAIL_RESTORE.set(None);
        let Err(e) = made else {
            panic!("expected an error")
        };
        let e = e.to_string();
        assert!(e.contains("ca.crt.corevpn-old"), "{e}");
        assert_eq!(
            std::fs::read_to_string(data.join("ca.crt.corevpn-old")).unwrap(),
            old_crt
        );
        // (the rest were put back, and their copies removed)
        assert!(!data.join("server.crt.corevpn-old").exists());
    }

    #[test]
    fn a_leftover_backup_is_never_deleted_unless_it_is_the_file() {
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir(&data).unwrap();
        initialize_pki(&data, "old.example.com", "Test Org").unwrap();
        // (a hard link of the file itself: harmless, removed)
        std::fs::hard_link(data.join("ca.crt"), data.join("ca.crt.corevpn-old")).unwrap();
        initialize_pki(&data, "mid.example.com", "Test Org").unwrap();
        assert!(!data.join("ca.crt.corevpn-old").exists());
        // (another file: maybe an old CA key's only copy, kept)
        std::fs::write(data.join("ca.key.corevpn-old"), "old ca key").unwrap();
        let old_crt = std::fs::read_to_string(data.join("ca.crt")).unwrap();
        assert!(initialize_pki(&data, "new.example.com", "Test Org").is_err());
        assert_eq!(
            std::fs::read_to_string(data.join("ca.key.corevpn-old")).unwrap(),
            "old ca key"
        );
        assert_eq!(
            std::fs::read_to_string(data.join("ca.crt")).unwrap(),
            old_crt
        );
    }

    #[test]
    fn a_pki_file_that_cannot_be_kept_replaces_nothing() {
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir(&data).unwrap();
        initialize_pki(&data, "old.example.com", "Test Org").unwrap();
        let old_crt = std::fs::read_to_string(data.join("ca.crt")).unwrap();
        // (in the way of ta.key's backup, and not removable as a file)
        std::fs::create_dir_all(data.join("ta.key.corevpn-old/x")).unwrap();
        assert!(initialize_pki(&data, "new.example.com", "Test Org").is_err());
        assert_eq!(
            std::fs::read_to_string(data.join("ca.crt")).unwrap(),
            old_crt
        );
        assert!(!data.join("ca.crt.corevpn-old").exists());
    }

    #[test]
    fn only_a_key_directory_directly_in_the_data_directory_is_made() {
        let data = Path::new("/srv/vpn");
        assert!(key_dir_made_with(Path::new("/srv/vpn/ca"), data));
        assert!(key_dir_made_with(data, data));
        assert!(!key_dir_made_with(
            Path::new("/srv/vpn/../corevpn-ca"),
            data
        ));
        assert!(!key_dir_made_with(Path::new("/srv/vpn/.."), data));
        assert!(!key_dir_made_with(Path::new("/srv/vpn/a/b"), data));
        assert!(!key_dir_made_with(Path::new("/srv/other"), data));
        // (an absolute spelling of a relative data directory too)
        let cwd = std::env::current_dir().unwrap();
        assert!(key_dir_made_with(
            &cwd.join("rel-data/ca"),
            Path::new("rel-data")
        ));
        assert!(key_dir_made_with(
            &cwd.join("rel-data"),
            Path::new("rel-data")
        ));
        let dir = tempdir().unwrap();
        let data = dir.path().join("new");
        let key = data.join("..").join("ca").join("ca.key");
        assert!(initialize_pki_with_ca_key(&data, &key, "vpn.example.com", "Test Org").is_err());
        assert!(!dir.path().join("ca").exists());
        // (a link put where the directory goes is never followed)
        std::fs::create_dir(&data).unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&elsewhere, data.join("ca")).unwrap();
            assert!(make_key_dir(&data.join("ca"), &data).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_secret_file_larger_than_it_said_is_read_whole() {
        // (a /proc file is regular, reports size 0, and has content)
        let text = read_secret_file(Path::new("/proc/self/status"), 1 << 20).unwrap();
        assert!(text.starts_with("Name:"));
        assert!(read_secret_file(Path::new("/proc/self/status"), 10).is_err());
    }

    #[test]
    fn the_ca_key_never_shares_a_name_with_another_pki_file() {
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        for other in ["ca.crt", "server.crt", "server.key", "ta.key"] {
            let e = initialize_pki_with_ca_key(&data, &data.join(other), "vpn.example.com", "Org");
            assert!(e.is_err(), "{other}");
        }
        assert!(!data.exists(), "nothing made");
        // (also through `..`, or a linked directory)
        std::fs::create_dir_all(data.join("keys")).unwrap();
        let refused =
            |key: &Path| match initialize_pki_with_ca_key(&data, key, "vpn.example.com", "Org") {
                Err(e) => e.to_string().contains("another PKI file"),
                Ok(_) => false,
            };
        assert!(refused(&data.join("keys/../ta.key")));
        // (nor a staged or backup copy's name)
        assert!(refused(&data.join("ca.crt.new")));
        assert!(refused(&data.join("ta.key.corevpn-old")));
        assert!(refused(&data.join(".server.key.new.1.a.tmp")));
        assert!(!clashes_with_pki_file(&data.join("ca.key"), &data));
        // (nor another file the services keep there)
        assert!(refused(&data.join("revoked-clients.json")));
        assert!(refused(&data.join("oauth.key")));
        assert!(!clashes_with_pki_file(
            &dir.path().join("ca.crt.new"),
            &data
        ));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&data, data.join("here")).unwrap();
            assert!(refused(&data.join("here/ca.crt")));
        }
    }

    #[test]
    fn a_root_owned_file_in_a_service_directory_takes_its_owner() {
        assert!(dir_owner_wins(true, 0, 999));
        assert!(!dir_owner_wins(true, 0, 0));
        assert!(!dir_owner_wins(true, 999, 0));
        assert!(!dir_owner_wins(true, 998, 999));
        // (a root-owned CA key stays root's)
        assert!(!dir_owner_wins(false, 0, 999));
    }

    #[test]
    fn a_key_directory_under_a_new_data_directory_is_made_with_it() {
        let dir = tempdir().unwrap();
        let data = dir.path().join("new");
        let key = data.join("ca").join("ca.key");
        initialize_pki_with_ca_key(&data, &key, "vpn.example.com", "Test Org").unwrap();
        assert!(key.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let made = std::fs::metadata(key.parent().unwrap()).unwrap();
            assert_eq!(made.permissions().mode() & 0o777, 0o700);
            assert_eq!(made.uid(), std::fs::metadata(&data).unwrap().uid());
        }
    }

    #[test]
    fn a_planted_directory_at_a_pki_name_replaces_nothing() {
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        let keys = dir.path().join("ca");
        std::fs::create_dir(&data).unwrap();
        std::fs::create_dir(&keys).unwrap();
        let key = keys.join("ca.key");
        initialize_pki_with_ca_key(&data, &key, "old.example.com", "Test Org").unwrap();
        let old_crt = std::fs::read_to_string(data.join("ca.crt")).unwrap();
        let old_key = std::fs::read_to_string(&key).unwrap();
        std::fs::remove_file(data.join("ta.key")).unwrap();
        std::fs::create_dir(data.join("ta.key")).unwrap();
        assert!(initialize_pki_with_ca_key(&data, &key, "new.example.com", "Test Org").is_err());
        assert_eq!(
            std::fs::read_to_string(data.join("ca.crt")).unwrap(),
            old_crt
        );
        assert_eq!(std::fs::read_to_string(&key).unwrap(), old_key);
        assert!(!data.join("ca.crt.new").exists() && !keys.join("ca.key.new").exists());
    }

    #[test]
    fn a_failed_pki_write_keeps_the_old_pki_whole() {
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        let ca_dir = dir.path().join("ca");
        std::fs::create_dir(&ca_dir).unwrap();
        let ca_key = ca_dir.join("ca.key");
        initialize_pki_with_ca_key(&data, &ca_key, "vpn.example.com", "Org").unwrap();
        let read = |p: &Path| std::fs::read(p).unwrap();
        let (old_key, old_cert) = (read(&ca_key), read(&data.join("ca.crt")));

        // The last file cannot be staged: nothing is replaced
        std::fs::create_dir(data.join("ta.key.new")).unwrap();
        assert!(initialize_pki_with_ca_key(&data, &ca_key, "vpn.example.com", "Org").is_err());
        assert_eq!(read(&ca_key), old_key);
        assert_eq!(read(&data.join("ca.crt")), old_cert);
        assert!(
            !ca_dir.join("ca.key.new").exists(),
            "staged files are removed"
        );
        assert!(!data.join("ca.crt.new").exists());
    }

    #[test]
    fn a_ca_key_anywhere_in_the_data_directory_keeps_from_its_owner() {
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(data.join("keys")).unwrap();
        assert!(in_data_dir(&data.join("ca.key"), &data));
        assert!(in_data_dir(&data.join("keys").join("ca.key"), &data));
        assert!(!in_data_dir(&dir.path().join("ca.key"), &data));
        assert!(!in_data_dir(&data, &data));
        // (out of it through `..`)
        assert!(!in_data_dir(&data.join("..").join("ca.key"), &data));
        // (a link planted at its name, leading out: still in it)
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/hostname", data.join("planted.key")).unwrap();
            assert!(in_data_dir(&data.join("planted.key"), &data));
        }
        assert!(!in_data_dir(
            &data.join("keys").join("..").join("..").join("k"),
            &data
        ));
        // (a link on the way, leading out: still in it, by its names)
        #[cfg(unix)]
        {
            let mine = dir.path().join("mine");
            std::fs::create_dir(&mine).unwrap();
            std::os::unix::fs::symlink(&mine, data.join("linked")).unwrap();
            assert!(in_data_dir(&data.join("linked").join("ca.key"), &data));
            // (and refused as the key's directory)
            assert!(check_key_dir_in_data_dir(&data.join("linked").join("ca.key"), &data).is_err());
            assert!(check_key_dir_in_data_dir(&data.join("keys").join("ca.key"), &data).is_ok());
            assert!(check_key_dir_in_data_dir(&data.join("ca.key"), &data).is_ok());
            assert!(check_key_dir_in_data_dir(&mine.join("ca.key"), &data).is_ok());
            // (a data directory that is a link, the key named through its
            // target, a link in it leading out: refused too)
            let linked_data = dir.path().join("data-link");
            std::os::unix::fs::symlink(&data, &linked_data).unwrap();
            assert!(
                check_key_dir_in_data_dir(&data.join("linked").join("ca.key"), &linked_data)
                    .is_err()
            );
            // (all of it reached through a link higher up, as macOS's /var
            // is: refused the same, the key named either way)
            let up = dir.path().join("up-link");
            std::os::unix::fs::symlink(dir.path(), &up).unwrap();
            let up_key = up.join("data").join("linked").join("ca.key");
            assert!(check_key_dir_in_data_dir(&up_key, &up.join("data-link")).is_err());
            assert!(check_key_dir_in_data_dir(&up_key, &up.join("data")).is_err());
            assert!(check_key_dir_in_data_dir(&up_key, &data).is_err());
            let up_fine = up.join("data").join("keys").join("ca.key");
            assert!(check_key_dir_in_data_dir(&up_fine, &linked_data).is_ok());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_staged_file_takes_the_owner_of_the_file_it_replaces() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempdir().unwrap();
        let ino = |m: Option<std::fs::Metadata>| m.map(|m| m.ino());
        let key = dir.path().join("ca.key");
        // Nothing to replace: the directory's owner
        assert_eq!(
            ino(owner_of(&key, dir.path(), true)),
            ino(std::fs::metadata(dir.path()).ok())
        );
        std::fs::write(&key, "old").unwrap();
        assert_eq!(
            ino(owner_of(&key, dir.path(), true)),
            ino(std::fs::metadata(&key).ok())
        );
        // Never a symlink's target
        let link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&key, &link).unwrap();
        assert_eq!(
            ino(owner_of(&link, dir.path(), true)),
            ino(std::fs::metadata(dir.path()).ok())
        );
        // (a new CA key in the server's data directory: never the
        // directory's owner, the server's user, but the writer's)
        assert!(owner_of(&dir.path().join("new.key"), dir.path(), false).is_none());
        // (nor an old key's owner other than root's, which it keeps)
        let kept = owner_of(&key, dir.path(), false);
        if nix::unistd::geteuid().is_root() {
            assert_eq!(ino(kept), ino(std::fs::metadata(&key).ok()));
        } else {
            assert!(kept.is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_ca_key_that_cannot_be_written_leaves_the_data_directory_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let data = dir.path().join("data");
        let ca_dir = dir.path().join("ca");
        std::fs::create_dir(&ca_dir).unwrap();
        std::fs::set_permissions(&ca_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        if std::fs::write(ca_dir.join("probe"), "").is_ok() {
            return; // root writes anywhere
        }
        let result =
            initialize_pki_with_ca_key(&data, &ca_dir.join("ca.key"), "vpn.example.com", "Org");
        std::fs::set_permissions(&ca_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(result.is_err());
        for name in ["ca.crt", "server.crt", "server.key", "ta.key"] {
            assert!(!data.join(name).exists(), "{name}");
        }
    }

    #[test]
    fn test_initialize_pki() {
        let dir = tempdir().unwrap();
        let (_ca, ta_key) = initialize_pki(dir.path(), "vpn.example.com", "Test Org").unwrap();

        assert!(dir.path().join("ca.crt").exists());
        assert!(dir.path().join("ca.key").exists());
        assert!(dir.path().join("server.crt").exists());
        assert!(dir.path().join("server.key").exists());
        assert!(dir.path().join("ta.key").exists());
        assert!(!ta_key.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn test_private_files_replace_symlinks_instead_of_following_them() {
        let dir = tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "untouched").unwrap();
        let link = dir.path().join("ca.key");
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        write_private_file(&link, "key").unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_file()
        );
        assert_eq!(std::fs::read_to_string(&link).unwrap(), "key");
        // No temporary files left behind
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn test_private_files_can_be_written_to_devices() {
        // Written through, not replaced (as root, replacing would work)
        write_private_file(Path::new("/dev/null"), "key").unwrap();
        assert!(
            !std::fs::metadata("/dev/null")
                .unwrap()
                .file_type()
                .is_file()
        );

        // /dev/fd/N resolves to a regular file when the descriptor is one
        // (e.g. stdout redirected to a file): still written through it
        let dir = tempdir().unwrap();
        let target = dir.path().join("out.ovpn");
        let file = std::fs::File::create(&target).unwrap();
        use std::os::fd::AsRawFd;
        let fd_path = format!("/dev/fd/{}", file.as_raw_fd());
        write_private_file(Path::new(&fd_path), "key").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "key");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn test_existing_files_in_read_only_directories_are_rewritten_in_place() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let target = dir.path().join("alice.ovpn");
        std::fs::write(&target, "a much longer old config").unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        let result = write_private_file(&target, "key");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        if nix_is_root() {
            // root can write the directory anyway: nothing to check
            return;
        }
        result.unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "key");
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    fn nix_is_root() -> bool {
        use std::os::unix::fs::MetadataExt;
        // a file we create is owned by our effective uid
        let probe = tempdir().unwrap();
        std::fs::metadata(probe.path()).unwrap().uid() == 0
    }

    #[cfg(unix)]
    #[test]
    fn test_new_file_fallback_creates_private_files_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let target = dir.path().join("a_b.ovpn");
        create_new_file(&target, b"key", 0o600).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "key");
        let mode = std::fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(
            create_new_file(&target, b"other", 0o600)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::AlreadyExists
        );
        // Not through a symlink either
        let link = dir.path().join("link.ovpn");
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), &link).unwrap();
        assert!(create_new_file(&link, b"key", 0o600).is_err());
        assert!(!dir.path().join("elsewhere").exists());
    }

    #[test]
    fn test_new_files_never_replace_existing_ones() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("a_b.ovpn");
        write_new_private_file(&target, "first").unwrap();
        let err = write_new_private_file(&target, "second").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "first");
        // No temporary file is left behind
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn test_long_file_names_can_be_written() {
        let dir = tempdir().unwrap();
        let target = dir.path().join(format!("{}.ovpn", "a".repeat(240)));
        write_private_file(&target, "key").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "key");
    }

    #[cfg(unix)]
    #[test]
    fn test_symlinks_to_devices_are_replaced_not_followed() {
        let dir = tempdir().unwrap();
        // e.g. a link planted in a shared directory, pointing at a device
        // or a FIFO its owner reads from
        let link = dir.path().join("alice.ovpn");
        std::os::unix::fs::symlink("/dev/null", &link).unwrap();
        write_private_file(&link, "key").unwrap();
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_file()
        );
        assert_eq!(std::fs::read_to_string(&link).unwrap(), "key");
    }

    #[cfg(unix)]
    #[test]
    fn test_pki_secrets_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        initialize_pki(dir.path(), "vpn.example.com", "Test Org").unwrap();
        for name in ["ca.key", "server.key", "ta.key"] {
            let mode = std::fs::metadata(dir.path().join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_client_configs_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let path = dir.path().join("alice.ovpn");
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private_file(&path, b"key material").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), b"key material");
    }

    #[test]
    fn test_client_names_never_become_paths() {
        let dir = tempdir().unwrap();
        let (ca, ta_key) = initialize_pki(dir.path(), "vpn.example.com", "Test Org").unwrap();
        let mut config = ServerConfig::default_config("vpn.example.com");
        config.server.data_dir = dir.path().to_path_buf();
        let generator = ConfigGenerator::new(config, ca, Some(ta_key));
        let generated = generator
            .generate_client_config("team/../alice", None)
            .unwrap();
        let filename = generated.filename();
        assert!(
            !filename.contains('/') && !filename.contains(".."),
            "{filename}"
        );
    }

    #[test]
    fn test_unrevocable_names_are_not_issued() {
        let dir = tempdir().unwrap();
        let (ca, ta_key) = initialize_pki(dir.path(), "vpn.example.com", "Test Org").unwrap();
        let mut config = ServerConfig::default_config("vpn.example.com");
        config.server.data_dir = dir.path().to_path_buf();
        let generator = ConfigGenerator::new(config, ca, Some(ta_key));
        for name in [" alice", "", "a\nb", &"x".repeat(65)] {
            assert!(
                generator.generate_client_config(name, None).is_err(),
                "{name:?}"
            );
        }
    }

    #[test]
    fn saving_never_replaces_another_clients_config() {
        let dir = tempdir().unwrap();
        let (ca, ta_key) = initialize_pki(dir.path(), "vpn.example.com", "Test Org").unwrap();
        let mut config = ServerConfig::default_config("vpn.example.com");
        config.server.data_dir = dir.path().to_path_buf();
        let generator = ConfigGenerator::new(config, ca, Some(ta_key));
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        // "a.b" and "a_b" share a file name
        let first = generator.generate_client_config("a.b", None).unwrap();
        let second = generator.generate_client_config("a_b", None).unwrap();
        assert_eq!(first.filename(), second.filename());
        let path = first.save(&out).unwrap();
        assert!(second.save(&out).is_err());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            first.ovpn_content,
            "kept"
        );
    }

    #[test]
    fn client_configs_carry_tls_auth_only_while_the_server_uses_it() {
        let dir = tempdir().unwrap();
        initialize_pki(dir.path(), "vpn.example.com", "Test Org").unwrap();
        let mut config = ServerConfig::default_config("vpn.example.com");
        config.server.data_dir = dir.path().to_path_buf();
        assert!(config.ta_key_path().exists());
        config.security.tls_auth = true;
        assert!(config.client_ta_key().unwrap().is_some());
        config.security.tls_auth = false;
        assert!(config.client_ta_key().unwrap().is_none());
        config.security.tls_auth = true;
        // (in a data directory no key was ever read from: one read before
        // and gone now is an error, the server still using it)
        let fresh = tempdir().unwrap();
        config.server.data_dir = fresh.path().to_path_buf();
        assert!(config.client_ta_key().unwrap().is_none(), "absent");
        // What the server refuses to start on (a directory, not text) is an
        // error, as for the server, never a config without tls-auth
        std::fs::create_dir(config.ta_key_path()).unwrap();
        assert!(config.client_ta_key().is_err(), "a directory");
        std::fs::remove_dir(config.ta_key_path()).unwrap();
        std::fs::write(config.ta_key_path(), [0xff, 0xfe, 0x00]).unwrap();
        assert!(config.client_ta_key().is_err(), "not text");
        std::fs::remove_file(config.ta_key_path()).unwrap();
        // One this user cannot read (the server may) is an error, not a
        // config without tls-auth
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(config.ta_key_path(), "x").unwrap();
            std::fs::set_permissions(config.ta_key_path(), std::fs::Permissions::from_mode(0o000))
                .unwrap();
            // (root reads anyway)
            if std::fs::read(config.ta_key_path()).is_err() {
                assert!(config.client_ta_key().is_err(), "unreadable");
            }
            std::fs::remove_file(config.ta_key_path()).unwrap();
        }
        // Only a static key comes out: never another file a link (or a
        // replaced ta.key) points to, such as the CA's private key, which is
        // an error (the server refuses to start on it); an empty one means
        // no tls-auth, as for the server
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path().join("ca.key"), config.ta_key_path()).unwrap();
            assert!(config.client_ta_key().is_err());
            std::fs::remove_file(config.ta_key_path()).unwrap();
        }
        std::fs::write(config.ta_key_path(), "").unwrap();
        assert_eq!(config.client_ta_key().unwrap(), None, "empty");
        let ta = corevpn_crypto::cert::format_static_key(&[7u8; 256]);
        std::fs::write(config.ta_key_path(), format!("# comment\n{ta}")).unwrap();
        assert_eq!(config.client_ta_key().unwrap(), Some(ta));
    }

    #[test]
    fn a_config_lasts_as_long_as_asked() {
        let dir = tempdir().unwrap();
        let (ca, ta_key) = initialize_pki(dir.path(), "vpn.example.com", "Test Org").unwrap();
        let mut config = ServerConfig::default_config("vpn.example.com");
        config.server.data_dir = dir.path().to_path_buf();
        let generator = ConfigGenerator::new(config, ca, Some(ta_key));
        let days_left = |generated: GeneratedConfig| {
            generated
                .certificate
                .not_after()
                .unwrap()
                .duration_since(std::time::SystemTime::now())
                .unwrap()
                .as_secs()
                / 86_400
        };
        let week = generator
            .generate_client_config_lasting("alice", None, 7)
            .unwrap();
        assert!((6..=7).contains(&days_left(week)));
        let default = generator.generate_client_config("bob", None).unwrap();
        assert!(days_left(default) > 7);
        // (none, or past the configured lifetime: refused)
        let most = generator.server_config.security.client_cert_lifetime_days;
        assert!(
            generator
                .generate_client_config_lasting("carol", None, 0)
                .is_err()
        );
        assert!(
            generator
                .generate_client_config_lasting("carol", None, most + 1)
                .is_err()
        );
        assert!(
            generator
                .generate_client_config_lasting("carol", None, most)
                .is_ok()
        );
    }

    #[test]
    fn test_reissue_after_revocation_is_not_revoked() {
        let dir = tempdir().unwrap();
        let (ca, ta_key) = initialize_pki(dir.path(), "vpn.example.com", "Test Org").unwrap();
        let mut config = ServerConfig::default_config("vpn.example.com");
        config.server.data_dir = dir.path().to_path_buf();
        let path = config.revocation_list_path();
        let generator = ConfigGenerator::new(config, ca, Some(ta_key));
        let identity = |generated: &GeneratedConfig| {
            let der = pem::parse(&generated.certificate.cert_pem).unwrap();
            corevpn_crypto::CertificateIdentity::from_der(der.contents()).unwrap()
        };

        let first = identity(&generator.generate_client_config("alice", None).unwrap());
        crate::RevocationList::update(&path, |l| l.revoke("alice")).unwrap();
        // Immediately, in the same second: no waiting, no clock dependence
        let second = identity(&generator.generate_client_config("alice", None).unwrap());

        let list = crate::RevocationList::load(&path).unwrap();
        assert!(list.is_revoked("alice", first.revocation_generation));
        assert!(!list.is_revoked("alice", second.revocation_generation));
    }
}

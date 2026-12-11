//! Interactive Setup Wizard
//!
//! Dead-simple setup experience for CoreVPN.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use axum::Json;
use axum::response::Html;
use console::{Emoji, Term, style};
use dialoguer::{Confirm, Input, Select, theme::ColorfulTheme};

use corevpn_config::{ServerConfig, generator::initialize_pki_with_ca_key};
use secrecy::SecretString;

static ROCKET: Emoji<'_, '_> = Emoji("🚀 ", "");
static LOCK: Emoji<'_, '_> = Emoji("🔒 ", "");
static CHECK: Emoji<'_, '_> = Emoji("✅ ", "[OK] ");
static GLOBE: Emoji<'_, '_> = Emoji("🌍 ", "");
static KEY: Emoji<'_, '_> = Emoji("🔑 ", "");
static GEAR: Emoji<'_, '_> = Emoji("⚙️  ", "");

/// Where a new PKI's CA key and revocation list go
#[derive(Debug)]
struct PkiLocations {
    ca_key: Option<PathBuf>,
    revocation_list: Option<PathBuf>,
    /// What to tell the admin of the CA key's place, if anything: see
    /// [`key_place_note`]
    key_note: Option<String>,
}

/// The note on a CA key `key` in the data directory `data_dir`, within the
/// VPN server's reach (a relative one, too): the server's user owns the
/// directory, so it can replace the key and the CA certificate there,
/// whoever writes them
fn key_place_note(key: &Path, data_dir: &Path) -> Option<String> {
    key_in_data_dir(key, data_dir).then(|| {
        format!(
            "Note: the CA key {} is in the data directory, within the VPN server's \
             reach whoever writes it: the server's user can replace it and the CA \
             certificate there with its own pair. (Written by root it stays root's, \
             mode 0600, so only a web UI run as root can issue from it.) Set \
             COREVPN_CA_KEY to a place only the issuing user can read instead (e.g. \
             /var/lib/corevpn-ca/ca.key, owned by the web UI's user, as the packages \
             do).",
            key.display()
        )
    })
}

/// The CA key note setup shows: none when it makes the PKI for a Kubernetes
/// Secret (`kubernetes`), in a throwaway container, where the key goes into
/// the Secret, never into a data directory a server runs from
fn shown_key_note(locations: &PkiLocations, kubernetes: bool) -> Option<&str> {
    if kubernetes {
        None
    } else {
        locations.key_note.as_deref()
    }
}

/// Whether `key` is the revocation list `list` or its lock file
fn key_is_list(key: &Path, list: &Path) -> bool {
    // (named as RevocationList names it)
    let lock = corevpn_config::RevocationList::lock_path_of(list);
    corevpn_config::server::same_place(key, list) || corevpn_config::server::same_place(key, &lock)
}

/// Whether `key` is in `data_dir`, by any spelling (relative, linked, or
/// `..`, as the kernel opens them), or by its names through a link in it
/// that leads out (as the library keeps such a key from the directory's
/// owner and refuses its directory)
fn key_in_data_dir(key: &Path, data_dir: &Path) -> bool {
    corevpn_config::generator::in_data_dir(key, data_dir)
}

/// Refuses a revocation list whose directory (other than the data
/// directory, which setup makes) does not exist
fn check_list_dir(list: &Path, data_dir: &Path) -> Result<()> {
    let list = data_dir.join(list);
    if let Some(dir) = list.parent().filter(|d| !d.as_os_str().is_empty()) {
        if !corevpn_config::server::same_place(dir, data_dir) && !dir.is_dir() {
            anyhow::bail!(
                "The revocation list's directory {} does not exist: create it, owned by \
                 the user that revokes (e.g. the web UI's) and mode 0750",
                dir.display()
            );
        }
    }
    Ok(())
}

/// Refuses `key`, the new PKI's CA key, if it is a file the services read
/// that is no CA key: a config (the main one or an instance's), its staged
/// copy or environment file, the OpenRC conf.d files, or another PKI file
/// in a config's data directory (renamed over, that file would be lost,
/// and the key left where the services read it)
fn check_key_is_no_other_file(config_dir: &Path, key: &Path) -> Result<()> {
    use corevpn_config::server::same_place;
    let mut configs = vec![config_dir.join("config.toml")];
    if let Ok(entries) = std::fs::read_dir(config_dir) {
        for entry in entries.flatten() {
            let config = entry.path().join("config.toml");
            if config.is_file() {
                configs.push(config);
            }
        }
    }
    // (OpenRC sources each, as root: the main services' and every
    // instance's or web UI copy's, corevpn-server.NAME and corevpn-web.NAME)
    let mut files = vec![
        PathBuf::from("/etc/conf.d/corevpn-server"),
        PathBuf::from("/etc/conf.d/corevpn-web"),
    ];
    if let Ok(entries) = std::fs::read_dir("/etc/conf.d") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("corevpn-server.") || name.starts_with("corevpn-web.") {
                files.push(entry.path());
            }
        }
    }
    for config in &configs {
        files.push(config.clone());
        files.push(staged_config_of(config));
        files.push(config.parent().unwrap_or(config_dir).join("environment"));
        // (and every file its services read, a systemd drop-in's included)
        for (_, env) in services_of(config)? {
            files.extend(env.files);
        }
    }
    if let Some(file) = files.iter().find(|f| {
        same_place(f, key)
            || std::fs::canonicalize(f)
                .is_ok_and(|f| std::fs::canonicalize(key).is_ok_and(|k| k == f))
    }) {
        anyhow::bail!(
            "The CA key cannot be {}, which is {}: set COREVPN_CA_KEY (or \
             security.ca_key) to another place",
            key.display(),
            file.display()
        );
    }
    // (nor any config's revocation list or its lock, where its services
    // look: its environment file first, as they take it, then the config)
    let is_key = |f: &Path| {
        same_place(f, key)
            || std::fs::canonicalize(f)
                .is_ok_and(|f| std::fs::canonicalize(key).is_ok_and(|k| k == f))
    };
    for config in &configs {
        let mut lists = Vec::new();
        // (a relative value from its data directory, as the services take it)
        // (one that cannot be told is refused: it may be the key's place)
        let data_dir = ServerConfig::data_dir_and_ca_key_of(config)
            .map_err(anyhow::Error::msg)?
            .map_or_else(
                || ServerConfig::default_config("").server.data_dir,
                |(dir, _)| dir,
            );
        // (each service's: the server and web UI may take it from
        // different files)
        for (_, list) in services_values(&services_of(config)?, "COREVPN_REVOCATION_LIST")?
            .into_iter()
            .flatten()
        {
            lists.push(data_dir.join(list));
        }
        lists.extend(ServerConfig::revocation_list_of(config).map_err(anyhow::Error::msg)?);
        for list in lists {
            if is_key(&list) || is_key(&corevpn_config::RevocationList::lock_path_of(&list)) {
                anyhow::bail!(
                    "The CA key cannot be {}, which is {}'s revocation list (or its \
                     lock) {}: set COREVPN_CA_KEY (or security.ca_key) to another place",
                    key.display(),
                    config.display(),
                    list.display()
                );
            }
        }
    }
    for config in &configs {
        // (nested, not a let chain: rust-version is 1.85)
        if let Ok(Some((dir, _))) = ServerConfig::data_dir_and_ca_key_of(config) {
            if corevpn_config::generator::clashes_with_pki_file(key, &dir) {
                anyhow::bail!(
                    "The CA key cannot be {}, a PKI file (or its staged or backup copy) \
                     of {}'s data directory {}: set COREVPN_CA_KEY (or security.ca_key) \
                     to another place",
                    key.display(),
                    config.display(),
                    dir.display()
                );
            }
        }
    }
    Ok(())
}

/// Refuses a relative `data_dir` where it would name another place here
/// than for the services, which run from `/` (systemd, OpenRC and the
/// container image alike): `revoke` and `client` would act on files the
/// servers never read. Setup writes it absolute.
pub fn check_data_dir_is_clear(config: &corevpn_config::ServerConfig) -> Result<()> {
    data_dir_clear_with(&config.server.data_dir, std::env::current_dir)
}

/// [`check_data_dir_is_clear`] for `revoke`, which uses the data directory
/// only to find the revocation list: a list named absolute (in the config
/// or the services' environment, followed first) names one place from
/// anywhere, whatever the data directory
pub fn check_revocation_list_is_clear(config: &corevpn_config::ServerConfig) -> Result<()> {
    revocation_list_clear_with(config, std::env::current_dir)
}

/// [`check_revocation_list_is_clear`], with the current directory read by `cwd`
fn revocation_list_clear_with(
    config: &corevpn_config::ServerConfig,
    cwd: impl FnOnce() -> std::io::Result<PathBuf>,
) -> Result<()> {
    if config.revocation_list_path().is_absolute() {
        return Ok(());
    }
    data_dir_clear_with(&config.server.data_dir, cwd)
}

/// [`check_data_dir_is_clear`], with the current directory read by `cwd`
fn data_dir_clear_with(
    data_dir: &Path,
    cwd: impl FnOnce() -> std::io::Result<PathBuf>,
) -> Result<()> {
    // (an absolute one names one place from anywhere: the current
    // directory, which may be gone, is never read for it)
    if data_dir.is_absolute() {
        return Ok(());
    }
    let cwd = cwd().context("Failed to read the current directory")?;
    data_dir_clear_from(data_dir, &cwd)
}

fn data_dir_clear_from(data_dir: &Path, cwd: &Path) -> Result<()> {
    if data_dir.is_relative() && cwd != Path::new("/") {
        anyhow::bail!(
            "server.data_dir {} is relative: the services read it from /, this shell \
             from {}; write it as an absolute path in the config (or run this from /)",
            data_dir.display(),
            cwd.display()
        );
    }
    Ok(())
}

/// The user the VPN server running `config` runs as, as its init system
/// says (as the upgrade helper's server_user_of reads it): under OpenRC
/// the `COREVPN_USER` of the service running it (see
/// [`openrc_server_user`]); systemd's `User=` of its unit (a drop-in's
/// included), root for a loaded unit without one; else the packages'
/// `corevpn`
fn server_user(config: &Path) -> Result<String> {
    if Path::new("/run/openrc").is_dir() {
        // (a conf.d it cannot read: said, never guessed)
        if let Some(user) = openrc_server_user(
            config,
            Path::new("/etc/corevpn"),
            Path::new("/etc/conf.d"),
            Path::new("/etc/init.d"),
        )? {
            return Ok(user);
        }
    } else if Path::new("/run/systemd/system").is_dir() {
        let unit = systemd_unit_of(config, Path::new("/etc/corevpn"), Role::Server)
            .unwrap_or_else(|| "corevpn-server.service".to_string());
        let shown = std::process::Command::new("systemctl")
            .args(["show", "-p", "LoadState", "-p", "User", &unit])
            .stderr(std::process::Stdio::null())
            .output();
        if let Some(out) = shown.ok().filter(|out| out.status.success()) {
            let text = String::from_utf8_lossy(&out.stdout);
            let field = |name: &str| {
                text.lines()
                    .find_map(|l| l.strip_prefix(name)?.strip_prefix('='))
                    .map(str::trim)
                    .unwrap_or_default()
                    .to_string()
            };
            if field("LoadState") == "loaded" {
                let user = field("User");
                return Ok(if user.is_empty() {
                    "root".to_string()
                } else {
                    user
                });
            }
        }
    }
    Ok("corevpn".to_string())
}

/// Under OpenRC, the `COREVPN_USER` of the service running `config` (with
/// `ETC`'s main config, conf.d files in `confd`, init scripts in `initd`),
/// as OpenRC runs it: the main server, by its conf.d's `COREVPN_CONFIG`
/// (else the main config); else the corevpn-server.NAME whose own conf.d,
/// sourced after the server's, names it (an empty one: the main config) or
/// inherits it, its own `COREVPN_USER` (an empty one: the default) over
/// the server's. `None` where none runs it, or none sets it; an error if
/// the server's conf.d is unclear, or none is found running it and another
/// instance's conf.d, skipped, is unclear (that one may run it).
fn openrc_server_user(
    config: &Path,
    etc: &Path,
    confd: &Path,
    initd: &Path,
) -> Result<Option<String>> {
    use corevpn_config::server::{env_file_assignment_as, same_place};
    let read = |file: &Path, var: &str| {
        env_file_assignment_as(file, var, true)
            .map_err(|e| anyhow::anyhow!("Cannot tell what {} sets {var} to: {e}", file.display()))
    };
    // (as the script takes it: empty, the main config; relative, from `/`)
    let runs = |value: Option<String>| match value.as_deref() {
        None | Some("") => etc.join("config.toml"),
        Some(v) => Path::new("/").join(v),
    };
    let server_confd = confd.join("corevpn-server");
    let server_config = read(&server_confd, "COREVPN_CONFIG")?;
    let server_user = read(&server_confd, "COREVPN_USER")?.filter(|u| !u.is_empty());
    if same_place(&runs(server_config.clone()), config) {
        return Ok(server_user);
    }
    let mut unclear = None;
    for script in std::fs::read_dir(initd).into_iter().flatten().flatten() {
        let name = script.file_name().to_string_lossy().into_owned();
        if !name.starts_with("corevpn-server.") {
            continue;
        }
        let own = confd.join(&name);
        // (one whose conf.d is unclear: noted and skipped, as
        // openrc_service_environment skips it; said only if no service is
        // found running `config`)
        let own_config = match read(&own, "COREVPN_CONFIG") {
            Ok(value) => value,
            Err(e) => {
                unclear.get_or_insert(e);
                continue;
            }
        };
        let config_runs = runs(if own_config.is_some() {
            own_config
        } else {
            server_config.clone()
        });
        if same_place(&config_runs, config) {
            return Ok(match read(&own, "COREVPN_USER")? {
                Some(user) if user.is_empty() => None,
                Some(user) => Some(user),
                None => server_user,
            });
        }
    }
    match unclear {
        Some(e) => Err(e),
        None => Ok(None),
    }
}

/// Gives `dir`, a data directory setup just made, to the VPN server's user
/// ([`server_user`]) and the `corevpn` group, mode 0750, when setup runs as
/// root and that user exists and is not root; changed only through a
/// handle to it, never through a link put at its name. The user it was
/// given to, if any.
fn give_to_service_user(dir: &Path, user: &str) -> std::io::Result<Option<String>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if !nix::unistd::geteuid().is_root() {
            return Ok(None);
        }
        // (a name, or a uid, as COREVPN_USER may give)
        let found = match user.parse::<u32>() {
            Ok(uid) => nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)),
            Err(_) => nix::unistd::User::from_name(user),
        };
        let Some(user) = found.ok().flatten().filter(|u| !u.uid.is_root()) else {
            return Ok(None);
        };
        let gid = crate::server::service_group().unwrap_or(user.gid.as_raw());
        let handle = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(dir)?;
        std::os::unix::fs::fchown(&handle, Some(user.uid.as_raw()), Some(gid))?;
        handle.set_permissions(std::fs::Permissions::from_mode(0o750))?;
        Ok(Some(user.name))
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, user);
        Ok(None)
    }
}

/// Refuses a config path setup could not save to, whatever the answers: a
/// link to nothing yet (e.g. one configuration management owns), refused
/// as ServerConfig::save refuses it, never replaced by a file of its own
/// with the target left unwritten; or a config mounted on its own, which
/// is rewritten in place, that cannot be written
fn check_config_path(config_path: &Path) -> Result<()> {
    if config_path.is_symlink() && !config_path.exists() {
        anyhow::bail!(
            "{} is a link to {}, which does not exist: create it first (or remove \
             the link), then run setup again",
            config_path.display(),
            std::fs::read_link(config_path)
                .unwrap_or_default()
                .display()
        );
    }
    if config_path.is_file() && corevpn_config::server::is_mount_point(config_path) {
        std::fs::OpenOptions::new()
            .write(true)
            .open(config_path)
            .with_context(|| {
                format!(
                    "{} is mounted on its own, so setup rewrites it in place, and \
                     cannot write it",
                    config_path.display()
                )
            })?;
    }
    Ok(())
}

/// `dir` and those of its ancestors that do not exist yet, deepest first
fn missing_dirs(dir: &Path) -> Vec<PathBuf> {
    dir.ancestors()
        .take_while(|d| !d.as_os_str().is_empty() && !d.exists())
        .map(Path::to_path_buf)
        .collect()
}

/// Removes the directories `made` (from [`missing_dirs`]), deepest first,
/// each only if empty: what a refused setup made, never anything in them
fn remove_made(made: &[PathBuf]) {
    let mut made = made.to_vec();
    made.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    made.dedup();
    for dir in made {
        let _ = std::fs::remove_dir(dir);
    }
}

/// The name setup stages the config at `config` under (beside the file a
/// linked config leads to)
fn staged_config_of(config: &Path) -> PathBuf {
    let config = std::fs::canonicalize(config).unwrap_or_else(|_| config.to_path_buf());
    let mut name = config.file_name().unwrap_or_default().to_os_string();
    name.push(".corevpn-new");
    config.with_file_name(name)
}

/// Refuses to run while a staged config an interrupted setup left is
/// there: it may hold the config for a PKI already put in place
fn check_no_staged_config(config: &Path) -> Result<()> {
    let staged = staged_config_of(config);
    if staged.exists() {
        anyhow::bail!(
            "{} is left from an interrupted setup. If that setup replaced the PKI \
             (ca.crt changed since), it is the config for it: move it over {}. \
             Otherwise delete it. Then run setup again",
            staged.display(),
            config.display()
        );
    }
    Ok(())
}

/// Writes `config` to `staged`, as the config at `existing` will be (see
/// `ServerConfig::write_staged`), with the corevpn group if there is one
fn stage_config(config: &ServerConfig, existing: &Path, staged: &Path) -> Result<()> {
    config
        .write_staged(existing, staged, crate::server::service_group())
        .context("Failed to write the configuration")?;
    Ok(())
}

/// Refuses `key`, the new PKI's CA key in `data_dir`, if it exists and an
/// instance config (`config_dir/NAME/config.toml`) for another data
/// directory uses it: its environment file's `COREVPN_CA_KEY`, else its
/// `security.ca_key`, else its data directory's `ca.key`
fn check_other_instances_key(config_dir: &Path, data_dir: &Path, key: &Path) -> Result<()> {
    use corevpn_config::server::{joined, same_place};
    let key = joined(key, Path::new("."));
    if !key.exists() {
        return Ok(());
    }
    let Ok(entries) = std::fs::read_dir(config_dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let instance = entry.path();
        let config = instance.join("config.toml");
        if !config.is_file() {
            continue;
        }
        let Some((instance_dir, configured)) =
            ServerConfig::data_dir_and_ca_key_of(&config).map_err(anyhow::Error::msg)?
        else {
            continue;
        };
        if same_place(&instance_dir, data_dir) {
            continue;
        }
        // (as its services get it, a systemd drop-in's included)
        let from_env = services_values(&services_of(&config)?, "COREVPN_CA_KEY")?
            .into_iter()
            .flatten()
            .next()
            .map(|(_, v)| PathBuf::from(v));
        let theirs = from_env
            .or(configured)
            .unwrap_or_else(|| PathBuf::from("ca.key"));
        if joined(&theirs, &instance_dir) == key {
            anyhow::bail!(
                "{} is the CA key of the instance {} (data directory {}): a new PKI in \
                 {} would replace it. Name another place for the new CA's key in \
                 COREVPN_CA_KEY",
                key.display(),
                config.display(),
                instance_dir.display(),
                data_dir.display()
            );
        }
    }
    Ok(())
}

/// Which of a config's services: the VPN server, which reads the revocation
/// list, or the web UI, which issues certificates with the CA key and
/// records revocations (an instance has no web UI of its own: its server's)
#[derive(Clone, Copy, Debug, PartialEq)]
enum Role {
    Server,
    Web,
}

/// What the services running a config get for a variable, as their init
/// system gives it them
#[derive(Debug, PartialEq)]
enum ServiceValue {
    /// No init system here runs the config (e.g. in a container): the
    /// process's own environment is the services'
    Unknown,
    /// Set, by `from`
    Set { from: String, value: String },
    /// Not set: the config's own place
    Unset,
    /// `file`, which may set it, cannot be read here
    Unreadable { file: PathBuf },
}

/// The init system reading a service's environment files
#[derive(Clone, Copy, Debug, PartialEq)]
enum Init {
    Systemd,
    OpenRc,
    /// None running the config here (e.g. setup in a chroot): read as the
    /// one running here, if any, reads a file
    Unknown,
}

/// Where the services running a config get their environment, as their
/// init system gives it
#[derive(Clone, Debug, PartialEq)]
struct ServiceEnvironment {
    /// Environment files, in the order read
    files: Vec<PathBuf>,
    /// The init system reading them: under systemd a later file overrides
    /// an earlier one; under OpenRC the first that sets a variable counts
    /// (the environment file over the service's conf.d file over the
    /// server's); each reads a file by its own rules
    init: Init,
    /// systemd's `Environment=` settings, which the files override; `None`
    /// for a value printed with an escape setup cannot decode as systemd
    /// gave it (e.g. `\t`, `\x41`)
    settings: Vec<(String, Option<String>)>,
}

impl ServiceEnvironment {
    /// What the services get for `var`. A value setup could not read as
    /// the services do is an error, never guessed.
    fn value(&self, var: &str) -> Result<ServiceValue> {
        let mut found = None;
        // (a file that may set it, unread: unless one read after it sets
        // it where a later file counts, its value is not known)
        let mut unreadable = None;
        let last_wins = self.init == Init::Systemd;
        for file in &self.files {
            use corevpn_config::server::{env_file_assignment_as, env_file_value_as};
            // (under systemd an empty value is passed on, overriding an
            // earlier file's: the config's place, as the services take it;
            // OpenRC's scripts skip one)
            let read = match self.init {
                Init::Systemd => env_file_assignment_as(file, var, false),
                Init::OpenRc => {
                    env_file_assignment_as(file, var, true).map(|v| v.filter(|v| !v.is_empty()))
                }
                // (no init system running it: read by both, as either may
                // once it runs; one they read otherwise refused, as the
                // upgrade helper leaves it)
                Init::Unknown => match (
                    env_file_value_as(file, var, false),
                    env_file_value_as(file, var, true),
                ) {
                    (Ok(systemd), Ok(openrc)) if systemd != openrc => Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "systemd and OpenRC's shell read it differently, and no init \
                             system runs here to tell which reads it",
                    )),
                    (systemd, openrc) => systemd.and(openrc),
                },
            };
            match read {
                Ok(Some(value)) => {
                    found = Some(ServiceValue::Set {
                        from: file.display().to_string(),
                        value,
                    });
                    if !last_wins {
                        break;
                    }
                    unreadable = None;
                }
                Ok(None) => {}
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    unreadable = Some(file.clone());
                }
                Err(e) => {
                    anyhow::bail!(
                        "Cannot tell what {} sets {var} to for the services: {e}",
                        file.display()
                    );
                }
            }
        }
        if let Some(file) = unreadable {
            return Ok(ServiceValue::Unreadable { file });
        }
        if let Some(found) = found {
            return Ok(found);
        }
        if let Some((_, value)) = self.settings.iter().rev().find(|(name, _)| name == var) {
            let Some(value) = value else {
                anyhow::bail!(
                    "The unit's Environment= sets {var} with an escape (e.g. `\\t`) \
                     this cannot read as systemd gives it: write the plain path there"
                );
            };
            return Ok(ServiceValue::Set {
                from: "the unit's Environment=".to_string(),
                value: value.clone(),
            });
        }
        Ok(ServiceValue::Unset)
    }
}

/// The `Environment=` settings as `systemctl show -p Environment --value`
/// prints them: blank-separated, one with blanks or quotes double-quoted
/// with backslash escapes. An escape of a quote, backslash, `$`, a
/// backquote or a blank is that character; any other (systemd's C escapes,
/// e.g. `\t` or `\x41`, for a control character) leaves the value `None`,
/// never misread.
fn parse_systemd_environment(line: &str) -> Vec<(String, Option<String>)> {
    let mut entries = Vec::new();
    let mut entry = String::new();
    let mut unclear = false;
    let mut in_entry = false;
    let mut quoted = false;
    let mut chars = line.chars();
    let escaped = |entry: &mut String, unclear: &mut bool, next: Option<char>| match next {
        Some(c @ ('"' | '\'' | '\\' | '$' | '`' | ' ')) => entry.push(c),
        _ => *unclear = true,
    };
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                quoted = false;
            } else if c == '\\' {
                escaped(&mut entry, &mut unclear, chars.next());
            } else {
                entry.push(c);
            }
            continue;
        }
        if c == ' ' || c == '\t' || c == '\n' {
            if in_entry {
                entries.push((std::mem::take(&mut entry), std::mem::take(&mut unclear)));
                in_entry = false;
            }
            continue;
        }
        in_entry = true;
        if c == '"' {
            quoted = true;
        } else if c == '\\' {
            escaped(&mut entry, &mut unclear, chars.next());
        } else {
            entry.push(c);
        }
    }
    if in_entry {
        entries.push((entry, unclear));
    }
    entries
        .into_iter()
        .filter_map(|(e, unclear)| {
            e.split_once('=')
                .map(|(n, v)| (n.to_string(), (!unclear).then(|| v.to_string())))
        })
        .collect()
}

/// A loaded systemd unit's environment, drop-ins included, as systemd
/// gives it the unit; `None` if systemd does not run `unit` here
fn systemd_unit_environment(unit: &str) -> Option<ServiceEnvironment> {
    let show = |property: &str| {
        std::process::Command::new("systemctl")
            .args(["show", "-p", property, "--value", unit])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
    };
    if show("LoadState")?.trim() != "loaded" {
        return None;
    }
    // (one per line, e.g. `/etc/corevpn/environment (ignore_errors=yes)`)
    let files = show("EnvironmentFiles")?
        .lines()
        .filter_map(|line| {
            let path = line
                .rsplit_once(" (ignore_errors=")
                .map_or(line, |(p, _)| p);
            (!path.is_empty()).then(|| PathBuf::from(path))
        })
        .collect();
    Some(ServiceEnvironment {
        files,
        init: Init::Systemd,
        settings: parse_systemd_environment(&show("Environment")?),
    })
}

/// The environment the services running `config_path` get, as their init
/// system gives it: a loaded systemd unit's (the main config's
/// corevpn-server, an instance's corevpn-server@NAME), else under OpenRC
/// the files the init script of the service running it reads (the
/// environment file beside the config that service is given, as it names
/// it, and for the main server its conf.d file after it; an instance
/// ignores both conf.d files); `None` where no init system here runs it.
/// A `COREVPN_CONFIG` that cannot be read as the services do is an error,
/// never guessed.
fn service_environment(config_path: &Path, role: Role) -> Result<Option<ServiceEnvironment>> {
    let config_path = match std::env::current_dir() {
        Ok(cwd) => absolute_from(config_path, &cwd),
        Err(_) => config_path.to_path_buf(),
    };
    let etc = Path::new("/etc/corevpn");
    if Path::new("/run/systemd/system").is_dir() {
        if let Some(env) = systemd_unit_of(&config_path, etc, role)
            .as_deref()
            .and_then(systemd_unit_environment)
        {
            return Ok(Some(env));
        }
    }
    if Path::new("/run/openrc").is_dir() {
        return openrc_service_environment(
            &config_path,
            role,
            etc,
            Path::new("/etc/conf.d"),
            Path::new("/etc/init.d"),
        );
    }
    Ok(None)
}

/// `path`, absolute: from `cwd` if relative, by its own names (links never
/// followed), so `config.toml` from an instance's directory is that
/// instance's
fn absolute_from(path: &Path, cwd: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

/// The systemd unit running absolute `config_path` in `role`:
/// `ETC/config.toml`'s corevpn-server or corevpn-web,
/// `ETC/NAME/config.toml`'s corevpn-server@NAME (either role): NAME as it
/// is, never systemd-escaped, as the template's paths use `%i`, the
/// instance as written (`%I` would undo escaping: `site-a` would run
/// `site/a`)
fn systemd_unit_of(config_path: &Path, etc: &Path, role: Role) -> Option<String> {
    use corevpn_config::server::same_place;
    if same_place(config_path, &etc.join("config.toml")) {
        return Some(match role {
            Role::Server => "corevpn-server.service".to_string(),
            Role::Web => "corevpn-web.service".to_string(),
        });
    }
    let dir = config_path.parent()?;
    (config_path.file_name() == Some(std::ffi::OsStr::new("config.toml"))
        && dir.parent().is_some_and(|parent| same_place(parent, etc)))
    .then(|| {
        dir.file_name()
            .map(|name| format!("corevpn-server@{}.service", name.to_string_lossy()))
    })
    .flatten()
}

/// Under OpenRC, the files the init script of the service running absolute
/// `config_path` reads (see [`service_environment`]), with `ETC`'s main
/// config, conf.d files in `confd` and init scripts in `initd`
fn openrc_service_environment(
    config_path: &Path,
    role: Role,
    etc: &Path,
    confd: &Path,
    initd: &Path,
) -> Result<Option<ServiceEnvironment>> {
    use corevpn_config::server::same_place;
    let main_config = etc.join("config.toml");
    // (the reading error kept, its kind telling what to do about it; a
    // relative one from `/`, where openrc-run runs the script)
    let named = |file: &Path| {
        corevpn_config::server::env_file_value_as(file, "COREVPN_CONFIG", true)
            .map(|v| v.map(|v| Path::new("/").join(v)))
            .map_err(|e| {
                anyhow::Error::new(e).context(format!(
                    "Cannot tell which config {} gives its service",
                    file.display()
                ))
            })
    };
    // (the environment file beside the config a service is given, as it
    // names it)
    let beside = |config: &Path| {
        config
            .parent()
            .unwrap_or(Path::new("/"))
            .join("environment")
    };
    // (a conf.d file that cannot be read as the scripts do is no stop
    // unless no service is known to run the config: one that is, is its
    // service, as two services never run one config, which would clash)
    let mut unclear: Option<anyhow::Error> = None;
    let mut note = |e: anyhow::Error| {
        unclear.get_or_insert(e);
    };
    // (the web UI's: the environment file beside the config its conf.d
    // gives it, then that conf.d)
    // (one that cannot be told: never the server's taken for the web UI's
    // where the server runs the config, the CA key being the web UI's)
    let mut web_unclear: Option<anyhow::Error> = None;
    if role == Role::Web {
        let web_confd = confd.join("corevpn-web");
        match named(&web_confd) {
            Ok(web_runs) => {
                let web_runs = web_runs.unwrap_or_else(|| main_config.clone());
                if same_place(&web_runs, config_path) {
                    return Ok(Some(ServiceEnvironment {
                        files: vec![beside(&web_runs), web_confd],
                        init: Init::OpenRc,
                        settings: Vec::new(),
                    }));
                }
            }
            Err(e) => web_unclear = Some(e),
        }
    }
    let server_confd = confd.join("corevpn-server");
    // (`None` where it cannot be told: its error kept as it is, its kind
    // telling what to do about it)
    let server_runs = match named(&server_confd) {
        Ok(runs) => Some(runs.unwrap_or_else(|| main_config.clone())),
        Err(e) => {
            note(e);
            None
        }
    };
    if let Some(main_runs) = &server_runs {
        if same_place(main_runs, config_path) {
            if let Some(e) = web_unclear {
                return Err(e);
            }
            // (the web UI's conf.d names another config: no web UI runs
            // this one, so none is compared with the server's, nor its
            // CA key taken from the server's conf.d, see roles_value)
            if role == Role::Web {
                return Ok(None);
            }
            return Ok(Some(ServiceEnvironment {
                files: vec![beside(main_runs), server_confd],
                init: Init::OpenRc,
                settings: Vec::new(),
            }));
        }
    }
    let scripts = std::fs::read_dir(initd).into_iter().flatten().flatten();
    for script in scripts {
        let name = script.file_name().to_string_lossy().into_owned();
        if !name.starts_with("corevpn-server.") {
            continue;
        }
        // (its own conf.d's, else the one OpenRC loads for it from the
        // server's; its places from its environment file alone, as its
        // script reads them)
        // (an empty one there, sourced after the server's, empties it:
        // the script's default, the main config, never the server's)
        let own = corevpn_config::server::env_file_assignment_as(
            &confd.join(&name),
            "COREVPN_CONFIG",
            true,
        )
        .map(|v| v.filter(String::is_empty).map(|_| main_config.clone()))
        .unwrap_or(None);
        let runs = match named(&confd.join(&name)) {
            Ok(Some(runs)) => runs,
            Ok(None) if own.is_some() => main_config.clone(),
            Ok(None) => match &server_runs {
                Some(runs) => runs.clone(),
                None => continue,
            },
            Err(e) => {
                note(e);
                continue;
            }
        };
        if same_place(&runs, config_path) {
            // (the web UI's own conf.d unclear: what it adds for this
            // config cannot be told, never this server's taken for it)
            if let Some(e) = web_unclear.take() {
                return Err(e);
            }
            return Ok(Some(ServiceEnvironment {
                files: vec![beside(&runs)],
                init: Init::OpenRc,
                settings: Vec::new(),
            }));
        }
    }
    match web_unclear.or(unclear) {
        Some(e) => Err(e),
        None => Ok(None),
    }
}

/// Where the packaged units are installed (systemd's, or OpenRC's init
/// script)
const PACKAGED_UNITS: [&str; 4] = [
    "/usr/lib/systemd/system/corevpn-server.service",
    "/lib/systemd/system/corevpn-server.service",
    "/etc/systemd/system/corevpn-server.service",
    "/etc/init.d/corevpn-server",
];

/// Where no init system runs `config` here: the environment file beside
/// it, which the packaged units read once they run (e.g. setup in a chroot),
/// where one of `units` is installed (not masked, i.e. a link to
/// /dev/null) and `config` is one they run (`ETC`'s main config or
/// `ETC/NAME/config.toml`); else none (e.g. a container, whose services
/// get their environment from the container alone, as `client` and
/// `revoke` take it there, or a config no packaged unit runs)
/// (`config` relative to `cwd`, e.g. `config.toml` from an instance's
/// directory, as [`service_environment`] takes it)
fn packaged_environment(
    config: &Path,
    cwd: Option<&Path>,
    etc: &Path,
    units: &[&str],
) -> Option<ServiceEnvironment> {
    let config = &cwd.map_or_else(|| config.to_path_buf(), |cwd| absolute_from(config, cwd));
    let masked =
        |path: &Path| std::fs::canonicalize(path).is_ok_and(|real| real == Path::new("/dev/null"));
    let unit = systemd_unit_of(config, etc, Role::Server)?;
    // (the systemd units that run it, in each directory a packaged unit is
    // in: the main one, or an instance's template and its own unit,
    // corevpn-server@NAME.service, which a mask may name)
    let names: Vec<&str> = if unit == "corevpn-server.service" {
        vec!["corevpn-server.service"]
    } else {
        vec!["corevpn-server@.service", &unit]
    };
    let systemd_dirs: Vec<&Path> = units
        .iter()
        .filter(|u| u.ends_with(".service"))
        .filter_map(|u| Path::new(u).parent())
        .collect();
    // (one masked anywhere, e.g. in /etc/systemd/system over the packaged
    // one in /usr/lib: none of systemd's counts; a link to nothing, e.g. a
    // stale one, is none installed)
    let systemd_masked = systemd_dirs
        .iter()
        .any(|d| names.iter().any(|n| masked(&d.join(n))));
    let systemd_installed = !systemd_masked
        && systemd_dirs
            .iter()
            .any(|d| std::fs::metadata(d.join(names[0])).is_ok());
    let openrc_installed = units
        .iter()
        .filter(|u| !u.ends_with(".service"))
        .any(|u| std::fs::metadata(u).is_ok() && !masked(Path::new(u)));
    (systemd_installed || openrc_installed).then(|| environment_beside(config))
}

/// The environment file beside `config`, as the packaged units read it
fn environment_beside(config: &Path) -> ServiceEnvironment {
    ServiceEnvironment {
        files: vec![
            config
                .parent()
                .unwrap_or(Path::new("/"))
                .join("environment"),
        ],
        init: Init::Unknown,
        settings: Vec::new(),
    }
}

/// The environments of `config`'s services, each with its role (its
/// server's, then its web UI's where that differs), as their init system
/// gives them; where none runs it here, the environment file beside it, as
/// the packaged units would read it: for the checks of where a CA key may
/// go, which take every file a service might read
fn services_of(config: &Path) -> Result<Vec<(Role, ServiceEnvironment)>> {
    services_with(config, |config| Some(environment_beside(config)))
}

/// [`services_of`], with `beside` giving the environment where no init
/// system runs `config` here
fn services_with(
    config: &Path,
    beside: impl FnOnce(&Path) -> Option<ServiceEnvironment>,
) -> Result<Vec<(Role, ServiceEnvironment)>> {
    let mut found: Vec<(Role, ServiceEnvironment)> = Vec::new();
    for role in [Role::Server, Role::Web] {
        if let Some(env) = service_environment(config, role)? {
            if !found.iter().any(|(_, e)| *e == env) {
                found.push((role, env));
            }
        }
    }
    if found.is_empty() {
        found.extend(beside(config).map(|env| (Role::Server, env)));
    }
    Ok(found)
}

/// What `services` give `var`, each as (where from, value): the CA key
/// only the web UI's, where it has its own environment (it alone issues
/// certificates, as `client` takes it), the revocation list every
/// service's. An empty value (systemd's `VAR=`) is the config's place, as
/// unset; one that cannot be read is an error, never guessed.
fn services_values(
    services: &[(Role, ServiceEnvironment)],
    var: &str,
) -> Result<Vec<Option<(String, String)>>> {
    let ca_key = var == "COREVPN_CA_KEY";
    let web_only = ca_key && services.iter().any(|(role, _)| *role == Role::Web);
    services
        .iter()
        .filter(|(role, _)| !web_only || *role == Role::Web)
        // (no web UI's: the CA key as `client` takes it, see roles_value)
        .map(|(_, env)| {
            let env = if ca_key && !web_only {
                ca_key_environment(env)
            } else {
                env.clone()
            };
            match env.value(var)? {
                ServiceValue::Set { from, value } if !value.is_empty() => Ok(Some((from, value))),
                ServiceValue::Unreadable { file } => anyhow::bail!(
                    "Cannot tell what {} sets {var} to for the services: fix that (or \
                 run this as a user that can read it, e.g. root)",
                    file.display()
                ),
                _ => Ok(None),
            }
        })
        .collect()
}

/// For a command run from a shell on `config_path` (e.g. `revoke`,
/// `client`): the CA key and revocation list the services use, so it acts
/// on the files they read (see [`service_environment`]). A value this
/// shell's environment sets to another file than theirs is refused; where
/// no init system here runs the config (e.g. a container) the process's
/// own environment is theirs. Where a file that may set one cannot be
/// read (e.g. as the web UI's user), the shell's value is taken as theirs,
/// else the config's, with a warning. Only `vars` are followed: `revoke`,
/// which never issues, is never stopped by the CA key's setting.
pub(crate) fn follow_service_environment(
    config_path: &Path,
    config: &mut ServerConfig,
    vars: &[&str],
) -> Result<()> {
    follow_service_environment_warning(config_path, config, vars, &mut |problem, _| {
        eprintln!("Warning: {problem}");
    })
}

/// [`follow_service_environment`], with its warnings given to `warn`
/// rather than printed, e.g. for `doctor` to report with its own findings,
/// each with whether it is only this user's lack of access to a file
/// (which root, or the services' user, would read)
pub(crate) fn follow_service_environment_warning(
    config_path: &Path,
    config: &mut ServerConfig,
    vars: &[&str],
    warn: &mut dyn FnMut(&str, bool),
) -> Result<()> {
    let own = ServerConfig::load_as_written(config_path)
        .with_context(|| format!("Failed to load config from {:?}", config_path))?;
    let server = service_environment(config_path, Role::Server);
    let web = service_environment(config_path, Role::Web);
    // (which service runs it, unclear, e.g. a conf.d file that sources
    // another, which the services run fine: told once, with what to do)
    let problem = [&server, &web]
        .into_iter()
        .find_map(|r| r.as_ref().err())
        .map(|e| (environment_problem(e), access_problem(e)));
    let (server, web) = (server.ok().flatten(), web.ok().flatten());
    // (none running it here: as setup takes it, see packaged_environment)
    let server = match (&server, &web, &problem) {
        (None, None, None) => packaged_environment(
            config_path,
            std::env::current_dir().ok().as_deref(),
            Path::new("/etc/corevpn"),
            &PACKAGED_UNITS,
        ),
        _ => server,
    };
    if let Some((problem, access)) = &problem {
        warn(problem, *access);
    }
    follow_service_environment_vars_with(
        config,
        &own,
        &|var| {
            guarded_value(
                problem.is_some(),
                std::env::var_os(var).is_some_and(|v| !v.is_empty()),
                var,
                || roles_value(server.as_ref(), web.as_ref(), var),
            )
        },
        &|var| std::env::var_os(var),
        vars,
        warn,
    )
}

/// What the services get for `var` (by `value`), unless which service runs
/// the config is unclear (`problem`): then never the config's place taken
/// for the services' (e.g. a revocation the servers never read), but this
/// shell's, if it sets one (`shell_sets`), else refused
fn guarded_value(
    problem: bool,
    shell_sets: bool,
    var: &str,
    value: impl FnOnce() -> Result<ServiceValue>,
) -> Result<ServiceValue> {
    if !problem {
        return value();
    }
    if shell_sets {
        return Ok(ServiceValue::Unknown);
    }
    anyhow::bail!(
        "Cannot tell where the services get {var}: set {var} here to the place \
         they use, or fix what is said above"
    )
}

/// Whether `e`, a reading problem, is only this user's lack of access (see
/// [`environment_problem`])
fn access_problem(e: &anyhow::Error) -> bool {
    e.chain()
        .find_map(|c| c.downcast_ref::<std::io::Error>())
        .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
}

/// Whether a web UI here runs `config_path`: under systemd a loaded
/// corevpn-web.service for the main config, under OpenRC the corevpn-web
/// whose conf.d names it
pub(crate) fn web_ui_runs(config_path: &Path) -> bool {
    let config_path = match std::env::current_dir() {
        Ok(cwd) => absolute_from(config_path, &cwd),
        Err(_) => config_path.to_path_buf(),
    };
    let etc = Path::new("/etc/corevpn");
    if Path::new("/run/systemd/system").is_dir() {
        let show = |unit: &str, property: &str| {
            std::process::Command::new("systemctl")
                .args(["show", "-p", property, "--value", unit])
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .output()
                .ok()
                .filter(|out| out.status.success())
                .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
        };
        return systemd_web_runs(&config_path, etc, &show);
    }
    if Path::new("/run/openrc").is_dir() {
        return openrc_web_runs(
            &config_path,
            etc,
            Path::new("/etc/conf.d"),
            Path::new("/etc/init.d"),
            Path::new("/etc/runlevels"),
            Path::new("/run/openrc/started"),
        );
    }
    false
}

/// [`web_ui_runs`] under systemd: the web UI's unit loaded and enabled or
/// running (one installed but neither, e.g. Debian's, not enabled by the
/// package, runs nothing), `show` giving a unit's property
fn systemd_web_runs(
    config_path: &Path,
    etc: &Path,
    show: &dyn Fn(&str, &str) -> Option<String>,
) -> bool {
    // (only the main config has a web UI unit: an instance's is its
    // server's own)
    let Some(unit) =
        systemd_unit_of(config_path, etc, Role::Web).filter(|unit| unit == "corevpn-web.service")
    else {
        return false;
    };
    if show(&unit, "LoadState").as_deref() != Some("loaded") {
        return false;
    }
    let enabled = show(&unit, "UnitFileState").is_some_and(|s| {
        matches!(
            s.as_str(),
            "enabled"
                | "enabled-runtime"
                | "linked"
                | "linked-runtime"
                | "alias"
                | "indirect"
                | "generated"
                | "transient"
        )
    });
    let active = show(&unit, "ActiveState")
        .is_some_and(|s| matches!(s.as_str(), "active" | "activating" | "reloading"));
    enabled || active
}

/// [`web_ui_runs`] under OpenRC: a corevpn-web script, or a copy of it
/// (`corevpn-web.NAME`), in a runlevel or started, whose conf.d names the
/// config (a copy's own conf.d over the one OpenRC also loads for it, the
/// main one's, as its script reads them); one that cannot be told is not
/// taken to run it
fn openrc_web_runs(
    config_path: &Path,
    etc: &Path,
    confd: &Path,
    initd: &Path,
    runlevels: &Path,
    started: &Path,
) -> bool {
    use corevpn_config::server::same_place;
    let named = |file: &Path| {
        corevpn_config::server::env_file_value_as(file, "COREVPN_CONFIG", true)
            .map(|v| v.map(|v| Path::new("/").join(v)))
    };
    let scripts = std::fs::read_dir(initd).into_iter().flatten().flatten();
    for script in scripts {
        let name = script.file_name().to_string_lossy().into_owned();
        if name != "corevpn-web" && !name.starts_with("corevpn-web.") {
            continue;
        }
        let wanted = started.join(&name).exists()
            || std::fs::read_dir(runlevels)
                .into_iter()
                .flatten()
                .flatten()
                .any(|level| level.path().join(&name).exists());
        if !wanted {
            continue;
        }
        // (a copy's own conf.d read as sourced after the main one's: an
        // empty value there sets the script's default, the main config)
        let own = match corevpn_config::server::env_file_assignment_as(
            &confd.join(&name),
            "COREVPN_CONFIG",
            true,
        ) {
            Ok(own) => own,
            Err(_) => continue,
        };
        let runs = match own {
            Some(runs) if runs.is_empty() => etc.join("config.toml"),
            Some(runs) => Path::new("/").join(runs),
            None if name == "corevpn-web" => etc.join("config.toml"),
            None => match named(&confd.join("corevpn-web")) {
                Ok(runs) => runs.unwrap_or_else(|| etc.join("config.toml")),
                Err(_) => continue,
            },
        };
        if same_place(&runs, config_path) {
            return true;
        }
    }
    false
}

/// What `e`, an error telling which service runs a config, means to the
/// user, with what to do about it by its kind: a file setup cannot read as
/// the services do, or one this user cannot read
fn environment_problem(e: &anyhow::Error) -> String {
    let kind = e
        .chain()
        .find_map(|c| c.downcast_ref::<std::io::Error>())
        .map(std::io::Error::kind);
    let advice = match kind {
        Some(std::io::ErrorKind::InvalidData) => {
            ": make that file plain `NAME=value` lines (as isolate-ca-key, in \
             /usr/lib/corevpn or <prefix>/lib/corevpn, requires)"
        }
        Some(std::io::ErrorKind::PermissionDenied) => {
            ": run this as a user that can read it (e.g. root)"
        }
        _ => "",
    };
    format!("{e:#}{advice}")
}

/// The environment a server's, where no web UI runs its config, gives the
/// CA key: under OpenRC the environment file beside the config alone,
/// never the server's conf.d, which no web UI reads; else all of it
fn ca_key_environment(server: &ServiceEnvironment) -> ServiceEnvironment {
    let mut env = server.clone();
    if env.init == Init::OpenRc {
        env.files.truncate(1);
    }
    env
}

/// Setup's next step for a client config: saved to a new file this user
/// owns, private (never one root owns in the current directory), once
/// issued; never issued over an existing file (e.g. another user's), none
/// left empty when issuing fails, and the config never left in the
/// admin's shell (all in one subshell)
const CLIENT_STEP: &str = "(umask 077; set -C; { [ ! -e user.ovpn ] || { echo 'user.ovpn exists: \
                           choose another name' >&2; false; }; } && cfg=\"$(sudo corevpn-server \
                           client --user user --output /dev/stdout)\" && printf '%s\\n' \
                           \"$cfg\" > user.ovpn)";

/// Setup's client step where no init system runs (e.g. a container): on
/// the Docker host, through the web UI's container, the only one with the CA
/// key, saved as [`CLIENT_STEP`] saves it
const CONTAINER_CLIENT_STEP: &str = "(umask 077; set -C; { [ ! -e user.ovpn ] || { echo \
                                     'user.ovpn exists: choose another name' >&2; false; }; } \
                                     && cfg=\"$(docker compose exec -T corevpn-web corevpn-server \
                                     client --user user --output /dev/stdout)\" && \
                                     printf '%s\\n' \"$cfg\" > user.ovpn)";

/// [`CONTAINER_CLIENT_STEP`] for the ghost Compose file, whose only
/// service with the CA key is the one-shot corevpn-admin
const GHOST_CLIENT_STEP: &str = "(umask 077; set -C; { [ ! -e user.ovpn ] || { echo \
                                 'user.ovpn exists: choose another name' >&2; false; }; } && \
                                 cfg=\"$(docker compose -f docker-compose.ghost.yaml run --rm -T \
                                 corevpn-admin client --user user --output /dev/stdout)\" \
                                 && printf '%s\\n' \"$cfg\" > user.ovpn)";

/// A new install's config for `public_host`: the defaults, and this
/// install's own random `web_ui_salt` (the web UI's CSRF key salt, with the
/// host and CA certificate: see `webui::csrf::deployment_of`)
fn install_config(public_host: &str) -> ServerConfig {
    let mut config = ServerConfig::default_config(public_host);
    config.server.web_ui_salt = Some(format!("{:032x}", rand::random::<u128>()));
    config
}

/// Setup's client steps, and where they run if not here: here, unless
/// setup runs in a container (`container`) with no init system (`init`):
/// then on the Docker host, for either Compose file
fn client_steps(init: bool, container: bool) -> (Option<&'static str>, Vec<&'static str>) {
    if init || !container {
        (None, vec![CLIENT_STEP])
    } else {
        (
            Some(
                "on the Docker host, in deploy/: with docker-compose.yaml, or with \
                 docker-compose.ghost.yaml (Helm: its notes):",
            ),
            vec![CONTAINER_CLIENT_STEP, GHOST_CLIENT_STEP],
        )
    }
}

/// What setup says before the commands that start the services through an
/// init system (`init`), by hand on a host with neither, or, from a
/// `container`, on the Docker host: the web UI refuses to start without its
/// admin password, which setup never writes
fn start_note(init: bool, container: bool) -> &'static str {
    if init {
        "First set COREVPN_ADMIN_PASSWORD in the environment file beside the config \
         (/etc/corevpn/environment for the main one): the web UI refuses to start without it; \
         set COREVPN_WEB_CSRF_KEY there too, a random secret its form key is made from. \
         Then:"
    } else if !container {
        "Give the web UI COREVPN_ADMIN_PASSWORD in its environment: it refuses to start \
         without it. Give it COREVPN_WEB_CSRF_KEY too, a random secret its form key is made \
         from (optional: unset, the key comes from the password). Then:"
    } else {
        "On the Docker host, in deploy/: with docker-compose.yaml, first write \
         COREVPN_ADMIN_PASSWORD (and COREVPN_WEB_CSRF_KEY) to .env (the web UI refuses to start \
         without the password), then run the \
         first line; with docker-compose.ghost.yaml (no web UI), the second (Helm: its notes):"
    }
}

/// How setup's next steps start the server and the web UI here: through
/// the init system running (systemd, else OpenRC), else in a `container` as
/// the deployment does, else through the host's own (e.g. runit)
fn start_steps(systemd: bool, openrc: bool, container: bool) -> Vec<&'static str> {
    if systemd {
        vec!["sudo systemctl enable --now corevpn-server corevpn-web"]
    } else if openrc {
        vec![
            "sudo rc-update add corevpn-server && sudo rc-update add corevpn-web",
            "sudo rc-service corevpn-server start && sudo rc-service corevpn-web start",
        ]
    } else if container {
        vec![
            "docker compose up -d",
            "docker compose -f docker-compose.ghost.yaml up -d",
        ]
    } else {
        vec![
            "neither systemd nor OpenRC runs here: run these through your init system \
             (e.g. runit), the server as root (it drops to the data directory's owner) and \
             the web UI as a user of its own that can read the CA key:",
            "corevpn-server run --config /etc/corevpn/config.toml",
            "corevpn-server web --config /etc/corevpn/config.toml",
        ]
    }
}

/// A line of setup's next steps
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StepLine {
    Heading,
    Note,
    Command,
    Blank,
}

/// Setup's next steps: starting the services here (through `systemd` or
/// `openrc`, from a `container` on the Docker host, or on a host with
/// neither) and issuing a client config (as the services run: the server
/// through its init system, never as root by hand, which could read the CA
/// key; a client config as a user that can read the CA key, e.g. root, or
/// from the web UI); or, making the PKI for a Kubernetes Secret
/// (`kubernetes`, as the Helm notes and deploy/kubernetes run setup, in a
/// throwaway container), loading it there instead
fn next_steps(
    systemd: bool,
    openrc: bool,
    container: bool,
    kubernetes: bool,
) -> Vec<(StepLine, &'static str)> {
    let mut lines = Vec::new();
    if kubernetes {
        lines.push((
            StepLine::Heading,
            "1. Load the PKI into the cluster's Secret:",
        ));
        lines.push((
            StepLine::Note,
            "as the Helm notes say (kubectl create secret generic ... --from-file), or \
             base64 into deploy/kubernetes/secret.yaml, then restart the server",
        ));
        lines.push((StepLine::Blank, ""));
        lines.push((StepLine::Heading, "2. Generate a client config:"));
        lines.push((
            StepLine::Note,
            "from the web UI, in the web pod, or, without a web UI, where the PKI was \
             made, as the Helm notes say",
        ));
    } else {
        let init = systemd || openrc;
        lines.push((StepLine::Heading, "1. Start the server and the web UI:"));
        lines.push((StepLine::Note, start_note(init, container)));
        for line in start_steps(systemd, openrc, container) {
            lines.push((StepLine::Command, line));
        }
        lines.push((StepLine::Blank, ""));
        // (to stdout, into a file this user owns, private, never one root
        // owns in the current directory)
        lines.push((
            StepLine::Heading,
            "2. Generate a client config (from the web UI, or):",
        ));
        let (place, steps) = client_steps(init, container);
        if let Some(place) = place {
            lines.push((StepLine::Note, place));
        }
        for step in steps {
            lines.push((StepLine::Command, step));
        }
    }
    lines.push((StepLine::Blank, ""));
    lines.push((
        StepLine::Heading,
        "3. Import the .ovpn file into your VPN client",
    ));
    lines
}

/// What a config's services get for `var`: the CA key as the web UI gets
/// it (it alone issues certificates; the server is kept from the key), the
/// revocation list as the server reads it, which the web UI, recording
/// revocations, must agree with
fn roles_value(
    server: Option<&ServiceEnvironment>,
    web: Option<&ServiceEnvironment>,
    var: &str,
) -> Result<ServiceValue> {
    let value = |env: Option<&ServiceEnvironment>| match env {
        Some(env) => env.value(var),
        None => Ok(ServiceValue::Unknown),
    };
    if var == "COREVPN_CA_KEY" {
        // (no web UI's: under OpenRC the environment file beside the config
        // alone, never the server's conf.d, which no web UI reads)
        let shared = match (web, server) {
            (None, Some(server)) => Some(ca_key_environment(server)),
            _ => None,
        };
        return value(web.or(shared.as_ref()).or(server));
    }
    let theirs = value(server.or(web))?;
    if let (Some(_), Some(_)) = (server, web) {
        // (as written, byte for byte, as the OpenRC init scripts and the
        // upgrade helper compare them: `revoked.json` and its full path,
        // `a//b` and `a/b`, or an unset value and the config's own list
        // named, count as different there, so here too, never one tool
        // going on where another refuses)
        let set = |v: &ServiceValue| match v {
            ServiceValue::Set { value, .. } if !value.is_empty() => Some(value.clone()),
            _ => None,
        };
        let other = value(web)?;
        let known = |v: &ServiceValue| matches!(v, ServiceValue::Set { .. } | ServiceValue::Unset);
        if known(&theirs) && known(&other) && set(&theirs) != set(&other) {
            let said = |v: &ServiceValue| match v {
                ServiceValue::Set { from, value } if !value.is_empty() => {
                    format!("{value} (from {from})")
                }
                _ => "the config's".to_string(),
            };
            anyhow::bail!(
                "The VPN server reads {var} as {} but the web UI as {}: make them the \
                 same, or revocations go where the server never looks",
                said(&theirs),
                said(&other)
            );
        }
    }
    Ok(theirs)
}

/// [`follow_service_environment`], with the config as written (`own`),
/// what the services get given by `services`, and this shell's
/// environment by `env`
#[cfg(test)]
fn follow_service_environment_with(
    config: &mut ServerConfig,
    own: &ServerConfig,
    services: &dyn Fn(&str) -> Result<ServiceValue>,
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<()> {
    follow_service_environment_vars_with(
        config,
        own,
        services,
        env,
        &["COREVPN_CA_KEY", "COREVPN_REVOCATION_LIST"],
        &mut |problem, _| eprintln!("Warning: {problem}"),
    )
}

/// [`follow_service_environment`]'s work, with the config as written
/// (`own`), what the services get given by `services`, this shell's
/// environment by `env`, for `vars` alone
fn follow_service_environment_vars_with(
    config: &mut ServerConfig,
    own: &ServerConfig,
    services: &dyn Fn(&str) -> Result<ServiceValue>,
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
    vars: &[&str],
    warn: &mut dyn FnMut(&str, bool),
) -> Result<()> {
    use corevpn_config::server::joined;
    let is_key = |var: &str| var == "COREVPN_CA_KEY";
    let set = |config: &mut ServerConfig, var: &str, value: Option<std::ffi::OsString>| {
        if is_key(var) {
            config.apply_ca_key_override(value);
        } else {
            config.apply_revocation_list_override(value);
        }
    };
    let place = |config: &ServerConfig, var: &str| {
        let path = if is_key(var) {
            config.ca_key_path()
        } else {
            config.revocation_list_path()
        };
        joined(&path, Path::new("."))
    };
    let take = |config: &mut ServerConfig, from: &ServerConfig, var: &str| {
        if is_key(var) {
            config.security.ca_key = from.security.ca_key.clone();
        } else {
            config.security.revocation_list = from.security.revocation_list.clone();
        }
    };
    for &var in vars {
        let shell = env(var).filter(|v| !v.is_empty());
        // (the services': what their init system gives them, over the
        // config's own)
        let mut theirs = own.clone();
        let from = match services(var)? {
            ServiceValue::Unknown => continue,
            ServiceValue::Unreadable { file } => {
                if shell.is_none() {
                    warn(
                        &format!(
                            "cannot read {}, which may set {var} for the services: using \
                             {} (run this as root, or set {var} to the place the services \
                             use)",
                            file.display(),
                            place(config, var).display()
                        ),
                        true,
                    );
                }
                continue;
            }
            ServiceValue::Set { from, value } => {
                set(&mut theirs, var, Some(value.into()));
                from
            }
            ServiceValue::Unset => "the config".to_string(),
        };
        if let Some(shell) = shell {
            let mut from_shell = own.clone();
            set(&mut from_shell, var, Some(shell));
            if place(&from_shell, var) != place(&theirs, var) {
                anyhow::bail!(
                    "{var} names {} here, but the services use {} (from {from}): \
                     unset it, or make them the same",
                    place(&from_shell, var).display(),
                    place(&theirs, var).display()
                );
            }
        }
        take(config, &theirs, var);
    }
    Ok(())
}

/// Where `setup` puts a new PKI in `data_dir`'s CA key and revocation list:
/// where COREVPN_CA_KEY and COREVPN_REVOCATION_LIST say, else where the
/// config being replaced (in `config_dir`) put them for this data directory
/// (e.g. the packaged /var/lib/corevpn-ca, which only the web UI's user can
/// read). Refuses when the services' environment files set them otherwise.
fn new_pki_locations(config_dir: &Path, data_dir: &Path) -> Result<PkiLocations> {
    // (where none runs it here, the file beside it only where the
    // packaged units, which read it, are installed, as `client` and
    // `revoke` take it: never a container's stray file)
    let services = services_with(&config_dir.join("config.toml"), |config| {
        packaged_environment(
            config,
            std::env::current_dir().ok().as_deref(),
            Path::new("/etc/corevpn"),
            &PACKAGED_UNITS,
        )
    })?;
    new_pki_locations_with(config_dir, data_dir, &services, &|var| {
        std::env::var_os(var)
    })
}

/// [`new_pki_locations`], with the services' environments given by
/// `services` and setup's by `env` (e.g. an empty one in tests, whatever
/// the shell running them exports)
fn new_pki_locations_with(
    config_dir: &Path,
    data_dir: &Path,
    services: &[(Role, ServiceEnvironment)],
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PkiLocations> {
    let config_path = config_dir.join("config.toml");
    // The services take these from their environment files over the
    // config: a new PKI placed by the config alone would land where they do
    // not look (and the key perhaps in the server's reach)
    // (each service's environment as its init system gives it, a systemd
    // unit's drop-ins included)
    for var in ["COREVPN_CA_KEY", "COREVPN_REVOCATION_LIST"] {
        // (as read below, a value that is not UTF-8 included; compared
        // with the services' as the services resolve them, so `a//b` and
        // `a/b` agree: no shell reader compares setup's own)
        let own = env(var).filter(|v| !v.is_empty()).map(PathBuf::from);
        let theirs = services_values(services, var)?;
        // (the services must agree, or no one place serves them all;
        // compared as written, byte for byte, as the OpenRC init scripts
        // and the upgrade helper compare them, never one tool going on
        // where another refuses)
        if theirs
            .windows(2)
            .any(|pair| pair[0].as_ref().map(|v| &v.1) != pair[1].as_ref().map(|v| &v.1))
        {
            anyhow::bail!(
                "The services get different {var} values from their environment \
                 files ({}): make them the same first",
                theirs
                    .iter()
                    .flatten()
                    .map(|(from, value)| format!("{value} from {from}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        let Some((from, theirs)) = theirs.into_iter().flatten().next() else {
            continue;
        };
        if let Some(own) = own {
            // (compared as written, `$` and all: systemd's EnvironmentFile=
            // expands nothing, so the units get exactly that; under OpenRC
            // an expanding value is refused above)
            // (as the services resolve them: relative to the data directory)
            if corevpn_config::server::joined(&own, data_dir)
                != corevpn_config::server::joined(Path::new(&theirs), data_dir)
            {
                anyhow::bail!(
                    "{var} is {} here but {theirs} (from {from}) for the services: \
                     make them the same, so the new PKI goes where they look",
                    own.display()
                );
            }
            continue;
        }
        anyhow::bail!(
            "{from} sets {var} to {theirs} for the services: set it for setup too \
             (`{var}={theirs}`), so the new PKI goes where they look"
        );
    }
    let from_env = |var: &str| env(var).filter(|v| !v.is_empty()).map(PathBuf::from);
    let revocation_list = match from_env("COREVPN_REVOCATION_LIST") {
        Some(list) => Some(list),
        None => ServerConfig::revocation_list_for_new_pki(&config_path, data_dir)
            .map_err(anyhow::Error::msg)?,
    };
    let ca_key = match from_env("COREVPN_CA_KEY") {
        // (never another data directory's key in use: replaced, that CA
        // would be lost for everything still sharing it)
        Some(key) => {
            // (as the services get theirs: the web UI's, a drop-in's
            // included, never a fixed list of files)
            let services_key = services_values(services, "COREVPN_CA_KEY")?
                .into_iter()
                .flatten()
                .next()
                .map(|(_, v)| PathBuf::from(v));
            ServerConfig::check_env_ca_key_for_new_pki(
                &config_path,
                data_dir,
                &key,
                services_key.as_deref(),
            )
            .map_err(anyhow::Error::msg)?;
            Some(key)
        }
        None => {
            ServerConfig::ca_key_for_new_pki(&config_path, data_dir).map_err(anyhow::Error::msg)?
        }
    };
    // (so must the revocation list's, which nothing makes: the web UI could
    // not record revocations there)
    if let Some(list) = &revocation_list {
        check_list_dir(list, data_dir)?;
    }
    // The CA key's directory must exist (setup does not make it root's):
    // refused here, before anything is asked or made
    let key_path = ca_key
        .as_ref()
        .map_or_else(|| data_dir.join("ca.key"), |key| data_dir.join(key));
    // (nor another instance's key in use: replaced, that instance's CA
    // would be lost)
    check_other_instances_key(config_dir, data_dir, &key_path)?;
    // (refused before anything is asked, as initialize_pki_with_ca_key
    // refuses it)
    check_key_is_no_other_file(config_dir, &key_path)?;
    // (as initialize_pki_with_ca_key checks them, before anything is made)
    corevpn_config::generator::check_pki_destinations(data_dir, &key_path)?;
    if corevpn_config::generator::clashes_with_pki_file(&key_path, data_dir) {
        anyhow::bail!(
            "The CA key cannot be {}, another PKI file (or its staged or backup \
             copy): set COREVPN_CA_KEY (or security.ca_key) to another place",
            key_path.display()
        );
    }
    // (nor the revocation list, or its lock: the first revocation would
    // write over the key)
    if let Some(list) = &revocation_list {
        if key_is_list(&key_path, &data_dir.join(list)) {
            anyhow::bail!(
                "The CA key {} cannot be the revocation list {} (or its lock): set \
                 COREVPN_CA_KEY and COREVPN_REVOCATION_LIST to different places",
                key_path.display(),
                data_dir.join(list).display()
            );
        }
    }
    // (one under the data directory is made with it)
    if let Some(dir) = key_path.parent().filter(|d| !d.as_os_str().is_empty()) {
        if !corevpn_config::generator::key_dir_made_with(dir, data_dir) && !dir.is_dir() {
            anyhow::bail!(
                "The CA key's directory {} does not exist: create it, owned by the \
                 user that issues certificates (e.g. the web UI's) and mode 0700",
                dir.display()
            );
        }
    }
    // (a key in the data directory, e.g. a relative one, is within the VPN
    // server's reach: told, by the caller)
    let key_note = key_place_note(&key_path, data_dir);
    Ok(PkiLocations {
        ca_key,
        revocation_list,
        key_note,
    })
}

/// Run interactive CLI setup
pub async fn run_interactive_setup(data_dir: &Path, kubernetes: bool) -> Result<()> {
    // (absolute, as saved in the config: the services resolve a relative
    // one against their own working directory, /, never setup's)
    let data_dir =
        &std::path::absolute(data_dir).context("Failed to resolve the data directory")?;
    let term = Term::stdout();
    term.clear_screen()?;

    println!();
    println!("  {}CoreVPN Setup Wizard", ROCKET);
    println!("  {}", style("═".repeat(40)).cyan());
    println!();
    println!("  This wizard will help you set up a secure VPN server");
    println!("  in just a few minutes. No Linux expertise required!");
    println!();

    // Where the new PKI's CA key and revocation list go, decided (or
    // refused) before any question is asked
    let locations = new_pki_locations(Path::new("/etc/corevpn"), data_dir)?;
    if let Some(note) = shown_key_note(&locations, kubernetes) {
        eprintln!("{note}");
    }
    check_no_staged_config(Path::new("/etc/corevpn/config.toml"))?;
    // (and a config that cannot be saved, as far as known before the
    // answers: checked again, with them, before anything is written)
    check_config_path(Path::new("/etc/corevpn/config.toml"))?;

    let theme = ColorfulTheme::default();

    // Step 1: Detect public IP
    println!("{}Step 1: Server Address", style("▶").cyan().bold());
    println!();

    let detected_ip = detect_public_ip().await;
    let public_host: String = if let Some(ip) = &detected_ip {
        println!("  {} Detected public IP: {}", CHECK, style(ip).green());
        Input::with_theme(&theme)
            .with_prompt("  Server hostname/IP (press Enter to use detected)")
            .default(ip.clone())
            .interact_text()?
    } else {
        println!("  Could not detect public IP automatically.");
        Input::with_theme(&theme)
            .with_prompt("  Enter your server's public hostname or IP")
            .interact_text()?
    };

    println!();

    // Step 2: Port selection
    println!("{}Step 2: Port Configuration", style("▶").cyan().bold());
    println!();

    let port_options = vec![
        "1194 (Standard OpenVPN port - recommended)",
        "443 (HTTPS port - works through most firewalls)",
        "Custom port",
    ];

    let port_selection = Select::with_theme(&theme)
        .with_prompt("  Select VPN port")
        .items(&port_options)
        .default(0)
        .interact()?;

    let port: u16 = match port_selection {
        0 => 1194,
        1 => 443,
        _ => Input::with_theme(&theme)
            .with_prompt("  Enter custom port")
            .validate_with(|input: &String| {
                input
                    .parse::<u16>()
                    .map(|_| ())
                    .map_err(|_| "Invalid port number")
            })
            .interact_text()?
            .parse()?,
    };

    println!();

    // Step 3: Protocol
    println!("{}Step 3: Protocol", style("▶").cyan().bold());
    println!();

    let protocol_options = vec![
        "UDP (faster, recommended)",
        "TCP (works through strict firewalls)",
    ];

    let protocol_selection = Select::with_theme(&theme)
        .with_prompt("  Select protocol")
        .items(&protocol_options)
        .default(0)
        .interact()?;

    let protocol = if protocol_selection == 0 {
        "udp"
    } else {
        "tcp"
    };

    println!();

    // Step 4: OAuth2 Setup
    println!("{}Step 4: Authentication", style("▶").cyan().bold());
    println!();

    let auth_options = vec![
        "Certificate only (simple, secure)",
        "Google Workspace (recommended for organizations)",
        "Microsoft Entra ID (Azure AD)",
        "Okta",
        "Skip OAuth2 for now (can add later)",
    ];

    let auth_selection = Select::with_theme(&theme)
        .with_prompt("  Select authentication method")
        .items(&auth_options)
        .default(0)
        .interact()?;

    let oauth_config = match auth_selection {
        1 => Some(setup_google_oauth(&theme)?),
        2 => Some(setup_microsoft_oauth(&theme)?),
        3 => Some(setup_okta_oauth(&theme)?),
        _ => None,
    };

    println!();

    // Step 5: Network configuration
    println!("{}Step 5: Network Configuration", style("▶").cyan().bold());
    println!();

    let tunnel_mode = Select::with_theme(&theme)
        .with_prompt("  VPN tunnel mode")
        .items(&[
            "Full tunnel (all traffic through VPN - most secure)",
            "Split tunnel (only specific networks through VPN)",
        ])
        .default(0)
        .interact()?;

    let redirect_gateway = tunnel_mode == 0;

    let subnet: String = Input::with_theme(&theme)
        .with_prompt("  VPN subnet")
        .default("10.8.0.0/24".to_string())
        .interact_text()?;

    println!();

    // Confirmation
    println!("{}Configuration Summary", style("▶").cyan().bold());
    println!();
    println!("  {} Server: {}:{}/{}", GLOBE, public_host, port, protocol);
    println!("  {} Subnet: {}", GEAR, subnet);
    println!(
        "  {} Full tunnel: {}",
        LOCK,
        if redirect_gateway { "Yes" } else { "No" }
    );
    if oauth_config.is_some() {
        println!("  {} OAuth2: Enabled", KEY);
    }
    println!();

    if !Confirm::with_theme(&theme)
        .with_prompt("  Proceed with setup?")
        .default(true)
        .interact()?
    {
        println!("  Setup cancelled.");
        return Ok(());
    }

    println!();

    // Create configuration
    println!("{}Setting up CoreVPN...", style("▶").cyan().bold());
    println!();

    // (the directories are created below, once nothing refuses)
    let config_dir = PathBuf::from("/etc/corevpn");

    // Build config, with the PKI locations decided above
    let config_path = config_dir.join("config.toml");
    let mut config = install_config(&public_host);
    config.server.data_dir = data_dir.to_path_buf();
    config.security.revocation_list = locations.revocation_list;
    config.security.ca_key = locations.ca_key;
    config.server.listen_addr =
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), port);
    config.server.protocol = protocol.to_string();
    config.network.subnet = subnet;
    config.network.redirect_gateway = redirect_gateway;

    if let Some(oauth) = oauth_config {
        config.oauth = Some(oauth);
    }

    // The config is written beside its place first, so a config that
    // cannot be saved stops setup before the PKI is replaced: never a new
    // PKI with the old config naming the old CA key
    // (beside the file a linked config leads to, which it replaces; with
    // the old one's owner and mode, e.g. the packages' root:corevpn 0640,
    // never root's umask: it may hold the OAuth client secret)
    // (a link to nothing yet, e.g. one configuration management owns:
    // refused, as ServerConfig::save refuses it, never replaced by a file
    // of its own with the target left unwritten)
    check_config_path(&config_path)?;
    let staged_config = staged_config_of(&config_path);
    // (as named, made absolute: which service runs it is told by that name,
    // e.g. /etc/corevpn/NAME/config.toml's corevpn-server@NAME, never by
    // where a linked directory leads)
    let named_config = match std::env::current_dir() {
        Ok(cwd) => absolute_from(&config_path, &cwd),
        Err(_) => config_path.clone(),
    };
    let config_path = std::fs::canonicalize(&config_path).unwrap_or(config_path);
    // (one mounted on its own is rewritten in place: refused now, if that
    // would be, never once the new PKI is in place)
    config
        .check_saves_in_place(&config_path)
        .context("Failed to save configuration")?;
    // (the directories only once nothing above refuses; those this run
    // made are removed again if a later step refuses, so a refused setup
    // leaves nothing)
    let mut made = missing_dirs(&config_dir);
    made.extend(missing_dirs(data_dir));
    let staged = std::fs::create_dir_all(&config_dir)
        .context("Failed to create config directory")
        .and_then(|()| {
            stage_config(&config, &config_path, &staged_config)
                .context("Failed to save configuration")
        })
        .and_then(|()| std::fs::create_dir_all(data_dir).context("Failed to create data directory"))
        .and_then(|()| {
            // (one this run made, as root: the packaged server's, as
            // /var/lib/corevpn is, so the PKI files in it, which take its
            // owner, are the server's to read, never root's alone)
            if made.iter().any(|d| d == data_dir) {
                let user = server_user(&named_config)?;
                match give_to_service_user(data_dir, &user)
                    .context("Failed to set up the data directory")?
                {
                    Some(given) => println!(
                        "  {} is new: given to {given} (group corevpn), the VPN \
                         server's user",
                        data_dir.display()
                    ),
                    None if nix::unistd::geteuid().is_root() => println!(
                        "  {} is new and stays root's: give it to the user the VPN \
                         server runs as ({user} was not found, or is root)",
                        data_dir.display()
                    ),
                    None => {}
                }
            }
            Ok(())
        });
    if let Err(e) = staged {
        let _ = std::fs::remove_file(&staged_config);
        remove_made(&made);
        return Err(e);
    }

    print!("  Generating PKI (certificates)... ");
    // (progress only: a closed stdout never stops setup between steps)
    let _ = io::stdout().flush();
    // (and the CA key's own directory, if the PKI makes it, e.g. for
    // COREVPN_CA_KEY=keys/ca.key)
    // (ca_key_path is under the data directory already: resolved once)
    let ca_key = corevpn_config::server::joined(&config.ca_key_path(), Path::new("."));
    if let Some(dir) = ca_key.parent() {
        made.extend(missing_dirs(dir));
    }
    let pki = initialize_pki_with_ca_key(data_dir, &config.ca_key_path(), &public_host, "CoreVPN");
    if let Err(e) = pki {
        let _ = std::fs::remove_file(&staged_config);
        remove_made(&made);
        return Err(anyhow::Error::new(e).context("Failed to initialize PKI"));
    }
    // Readable by the corevpn group at once (the packaged web UI's), not
    // only once the server next starts
    crate::server::share_ta_key(&data_dir.join("ta.key"), crate::server::service_group());
    println!("{}", CHECK);

    // Save config
    print!("  Saving configuration... ");
    // (progress only: a closed stdout never stops setup between steps)
    let _ = io::stdout().flush();
    // (a config bind-mounted on its own, e.g. into a container, takes no
    // rename: rewritten in place instead)
    let renamed = match std::fs::rename(&staged_config, &config_path) {
        // (as ServerConfig::save writes it: never a secret left readable by
        // all, and the old text back if the write fails)
        Err(e) if matches!(e.raw_os_error(), Some(libc::EBUSY | libc::EXDEV)) => {
            match config.save(&config_path) {
                Ok(()) => {
                    // (saved: a staged copy left behind is only a leftover)
                    if let Err(e) = std::fs::remove_file(&staged_config) {
                        eprintln!(
                            "  warning: could not remove {}: {e}; delete it before setup runs again",
                            staged_config.display()
                        );
                    }
                    Ok(())
                }
                Err(e) => Err(std::io::Error::other(e)),
            }
        }
        other => other,
    };
    // (durable: a crash after this never leaves the old config next to the
    // new PKI, which may name another CA key)
    if renamed.is_ok() {
        corevpn_config::server::sync_parent_dir(&config_path);
    }
    renamed.with_context(|| {
        format!(
            "Failed to save configuration: the new PKI is in place, and its config is \
             {}: copy it to {} yourself",
            staged_config.display(),
            config_path.display()
        )
    })?;
    println!("{}", CHECK);

    // Print success message
    println!();
    println!("  {}", style("═".repeat(50)).green());
    println!("  {} {}", CHECK, style("Setup Complete!").green().bold());
    println!("  {}", style("═".repeat(50)).green());
    println!();
    println!("  {}Next steps:", ROCKET);
    println!();
    let systemd = Path::new("/run/systemd/system").is_dir();
    let openrc = Path::new("/run/openrc").is_dir();
    // (in a container: Docker's mark, or Podman's)
    let container = Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists();
    for (kind, text) in next_steps(systemd, openrc, container, kubernetes) {
        match kind {
            StepLine::Heading => println!("  {text}"),
            StepLine::Note => println!("     {text}"),
            StepLine::Command => println!("     {}", style(text).cyan()),
            StepLine::Blank => println!(),
        }
    }
    println!();

    if config.oauth.is_some() {
        println!("  {}OAuth2 is configured. Users will authenticate", KEY);
        println!("  through your identity provider on first connect.");
        println!();
    }

    println!("  Configuration saved to: {:?}", config_path);
    println!("  Data directory: {:?}", data_dir);
    println!();

    Ok(())
}

/// Run web-based setup
pub async fn run_web_setup(_data_dir: &Path) -> Result<()> {
    use axum::{
        Router,
        routing::{get, post},
    };

    println!();
    println!("  {}CoreVPN Web Setup", ROCKET);
    println!();
    println!("  Starting web setup interface...");
    println!();

    let addr = SocketAddr::from(([127, 0, 0, 1], 8080));

    println!("  Open your browser to:");
    println!("  {}", style(format!("http://{}", addr)).cyan().bold());
    println!();
    println!("  Press Ctrl+C to cancel");
    println!();

    // Simple web setup (placeholder - would be a full SPA in production)
    let app = Router::new()
        .route("/", get(setup_page))
        .route("/api/setup", post(handle_setup));

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}

async fn setup_page() -> Html<&'static str> {
    Html(
        r#"
<!DOCTYPE html>
<html>
<head>
    <title>CoreVPN Setup</title>
    <style>
        body { font-family: -apple-system, sans-serif; max-width: 600px; margin: 50px auto; padding: 20px; }
        h1 { color: #2563eb; }
        .form-group { margin: 20px 0; }
        label { display: block; margin-bottom: 5px; font-weight: bold; }
        input, select { width: 100%; padding: 10px; border: 1px solid #ddd; border-radius: 5px; }
        button { background: #2563eb; color: white; padding: 15px 30px; border: none; border-radius: 5px; cursor: pointer; font-size: 16px; }
        button:hover { background: #1d4ed8; }
        .success { background: #d1fae5; padding: 20px; border-radius: 5px; margin-top: 20px; }
    </style>
</head>
<body>
    <h1>🚀 CoreVPN Setup</h1>
    <p>Configure your VPN server in seconds.</p>

    <form id="setup-form">
        <div class="form-group">
            <label>Server Hostname/IP</label>
            <input type="text" name="public_host" placeholder="vpn.example.com" required>
        </div>

        <div class="form-group">
            <label>Port</label>
            <select name="port">
                <option value="1194">1194 (Standard)</option>
                <option value="443">443 (HTTPS)</option>
            </select>
        </div>

        <div class="form-group">
            <label>Protocol</label>
            <select name="protocol">
                <option value="udp">UDP (Faster)</option>
                <option value="tcp">TCP (More Compatible)</option>
            </select>
        </div>

        <div class="form-group">
            <label>VPN Subnet</label>
            <input type="text" name="subnet" value="10.8.0.0/24">
        </div>

        <button type="submit">Setup Server</button>
    </form>

    <div id="result" style="display:none" class="success">
        <h3>✅ Setup Complete!</h3>
        <p>Your VPN server is configured. Run <code>corevpn-server run</code> to start.</p>
    </div>

    <script>
        document.getElementById('setup-form').onsubmit = async (e) => {
            e.preventDefault();
            const form = new FormData(e.target);
            const data = Object.fromEntries(form);

            const resp = await fetch('/api/setup', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify(data)
            });

            if (resp.ok) {
                document.getElementById('result').style.display = 'block';
                e.target.style.display = 'none';
            }
        };
    </script>
</body>
</html>
"#,
    )
}

async fn handle_setup(Json(_data): Json<serde_json::Value>) -> Json<serde_json::Value> {
    // In a real implementation, this would perform the actual setup
    Json(serde_json::json!({"status": "ok"}))
}

/// Detect public IP address
async fn detect_public_ip() -> Option<String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .ok()?;

    // Try multiple services
    let services = [
        "https://api.ipify.org",
        "https://ifconfig.me/ip",
        "https://icanhazip.com",
    ];

    for service in services {
        if let Ok(resp) = client.get(service).send().await {
            if let Ok(ip) = resp.text().await {
                let ip = ip.trim().to_string();
                if !ip.is_empty() && ip.parse::<std::net::IpAddr>().is_ok() {
                    return Some(ip);
                }
            }
        }
    }

    None
}

fn setup_google_oauth(theme: &ColorfulTheme) -> Result<corevpn_config::server::OAuthSettings> {
    println!();
    println!("  {}Google Workspace OAuth2 Setup", KEY);
    println!();
    println!("  To set up Google OAuth2:");
    println!("  1. Go to https://console.cloud.google.com/apis/credentials");
    println!("  2. Create a new OAuth 2.0 Client ID");
    println!("  3. Set the redirect URI to: http://localhost:8080/callback");
    println!();

    let client_id: String = Input::with_theme(theme)
        .with_prompt("  Google Client ID")
        .interact_text()?;

    let client_secret: String = Input::with_theme(theme)
        .with_prompt("  Google Client Secret")
        .interact_text()?;

    let domain: String = Input::with_theme(theme)
        .with_prompt("  Allowed domain (e.g., company.com, leave empty for all)")
        .allow_empty(true)
        .interact_text()?;

    Ok(corevpn_config::server::OAuthSettings {
        enabled: true,
        provider: "google".to_string(),
        client_id,
        client_secret: SecretString::new(client_secret),
        issuer_url: None,
        tenant_id: None,
        domain: None,
        allowed_domains: if domain.is_empty() {
            vec![]
        } else {
            vec![domain]
        },
        required_groups: vec![],
        oauth_port: 9000,
        external_url: None,
        session_lifetime_sec: 86400,
    })
}

fn setup_microsoft_oauth(theme: &ColorfulTheme) -> Result<corevpn_config::server::OAuthSettings> {
    println!();
    println!("  {}Microsoft Entra ID OAuth2 Setup", KEY);
    println!();
    println!("  To set up Microsoft OAuth2:");
    println!("  1. Go to https://portal.azure.com/#blade/Microsoft_AAD_RegisteredApps");
    println!("  2. Register a new application");
    println!("  3. Add a client secret");
    println!();

    let client_id: String = Input::with_theme(theme)
        .with_prompt("  Application (client) ID")
        .interact_text()?;

    let client_secret: String = Input::with_theme(theme)
        .with_prompt("  Client Secret")
        .interact_text()?;

    let tenant_id: String = Input::with_theme(theme)
        .with_prompt("  Tenant ID (or 'common' for multi-tenant)")
        .default("common".to_string())
        .interact_text()?;

    Ok(corevpn_config::server::OAuthSettings {
        enabled: true,
        provider: "microsoft".to_string(),
        client_id,
        client_secret: SecretString::new(client_secret),
        issuer_url: None,
        tenant_id: Some(tenant_id),
        domain: None,
        allowed_domains: vec![],
        required_groups: vec![],
        oauth_port: 9000,
        external_url: None,
        session_lifetime_sec: 86400,
    })
}

fn setup_okta_oauth(theme: &ColorfulTheme) -> Result<corevpn_config::server::OAuthSettings> {
    println!();
    println!("  {}Okta OAuth2 Setup", KEY);
    println!();
    println!("  To set up Okta OAuth2:");
    println!("  1. Go to your Okta Admin Console");
    println!("  2. Create a new OIDC application");
    println!();

    let domain: String = Input::with_theme(theme)
        .with_prompt("  Okta domain (e.g., company.okta.com)")
        .interact_text()?;

    let client_id: String = Input::with_theme(theme)
        .with_prompt("  Client ID")
        .interact_text()?;

    let client_secret: String = Input::with_theme(theme)
        .with_prompt("  Client Secret")
        .interact_text()?;

    Ok(corevpn_config::server::OAuthSettings {
        enabled: true,
        provider: "okta".to_string(),
        client_id,
        client_secret: SecretString::new(client_secret),
        issuer_url: None,
        tenant_id: None,
        domain: Some(domain),
        allowed_domains: vec![],
        required_groups: vec![],
        oauth_port: 9000,
        external_url: None,
        session_lifetime_sec: 86400,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn each_install_gets_its_own_web_ui_salt() {
        let (one, other) = (
            install_config("vpn.example.com"),
            install_config("vpn.example.com"),
        );
        let salt = one.server.web_ui_salt.clone().unwrap();
        assert_eq!(salt.len(), 32);
        assert_ne!(one.server.web_ui_salt, other.server.web_ui_salt);
        // (kept as the config is written and read again)
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        one.save(&path).unwrap();
        let read = ServerConfig::load(&path).unwrap();
        assert_eq!(read.server.web_ui_salt.as_deref(), Some(salt.as_str()));
    }

    #[test]
    fn revoke_minds_the_data_directory_only_for_a_list_in_it() {
        let mut config = corevpn_config::ServerConfig::default_config("vpn.example.com");
        config.server.data_dir = PathBuf::from("data");
        let elsewhere = || Ok(PathBuf::from("/root"));
        // (the list in the relative data directory: refused away from /)
        assert!(super::revocation_list_clear_with(&config, elsewhere).is_err());
        assert!(super::revocation_list_clear_with(&config, || Ok(PathBuf::from("/"))).is_ok());
        // (a list named absolute: the same from anywhere)
        config.security.revocation_list = Some(PathBuf::from(
            "/var/lib/corevpn-revocation/revoked-clients.json",
        ));
        assert!(super::revocation_list_clear_with(&config, elsewhere).is_ok());
        // (a relative one, in the data directory: refused again)
        config.security.revocation_list = Some(PathBuf::from("revoked.json"));
        assert!(super::revocation_list_clear_with(&config, elsewhere).is_err());
    }

    use super::*;

    #[test]
    fn a_refused_setup_removes_only_the_directories_it_made() {
        let root = tempfile::tempdir().unwrap();
        let existing = root.path().join("existing");
        std::fs::create_dir(&existing).unwrap();
        let config_dir = existing.join("etc/corevpn");
        let data_dir = root.path().join("var/lib/corevpn");
        let mut made = missing_dirs(&config_dir);
        made.extend(missing_dirs(&data_dir));
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        remove_made(&made);
        assert!(existing.is_dir());
        assert!(!existing.join("etc").exists());
        assert!(!root.path().join("var").exists());
    }

    #[test]
    fn a_key_in_the_data_directory_is_found_by_any_spelling() {
        let cwd = std::env::current_dir().unwrap();
        assert!(key_in_data_dir(&cwd.join("data/ca.key"), Path::new("data")));
        assert!(key_in_data_dir(Path::new("data/ca.key"), &cwd.join("data")));
        assert!(!key_in_data_dir(
            Path::new("data/../ca.key"),
            Path::new("data")
        ));
        assert!(!key_in_data_dir(
            Path::new("/srv/ca/ca.key"),
            Path::new("data")
        ));
        // (through a link in it leading out: still in it)
        #[cfg(unix)]
        {
            let dir = tempfile::tempdir().unwrap();
            let data = dir.path().join("data");
            std::fs::create_dir(&data).unwrap();
            std::os::unix::fs::symlink(dir.path(), data.join("out")).unwrap();
            assert!(key_in_data_dir(&data.join("out/ca.key"), &data));
        }
    }

    #[test]
    fn the_ca_key_is_never_the_revocation_list() {
        let list = Path::new("/var/lib/corevpn-revocation/revoked-clients.json");
        assert!(key_is_list(list, list));
        assert!(key_is_list(
            Path::new("/var/lib/corevpn-revocation/revoked-clients.json.lock"),
            list
        ));
        assert!(!key_is_list(Path::new("/var/lib/corevpn-ca/ca.key"), list));
        // (a list without the .json extension gets one on its lock)
        assert!(key_is_list(
            Path::new("/var/lib/corevpn-revocation/revoked.json.lock"),
            Path::new("/var/lib/corevpn-revocation/revoked")
        ));
    }

    #[test]
    fn a_revocation_list_needs_its_directory() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        assert!(check_list_dir(Path::new("revoked-clients.json"), &data).is_ok());
        assert!(check_list_dir(&dir.path().join("list.json"), &data).is_ok());
        assert!(check_list_dir(&dir.path().join("none/list.json"), &data).is_err());
        // (the data directory by another spelling, made by setup)
        let cwd = std::env::current_dir().unwrap();
        assert!(check_list_dir(&cwd.join("rel-data/list.json"), Path::new("rel-data")).is_ok());
    }

    #[test]
    fn a_key_at_a_config_or_another_data_directorys_pki_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("old");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            format!("[server]\ndata_dir = \"{}\"\n", old.display()),
        )
        .unwrap();
        assert!(check_key_is_no_other_file(dir.path(), &dir.path().join("config.toml")).is_err());
        assert!(check_key_is_no_other_file(dir.path(), &dir.path().join("environment")).is_err());
        assert!(check_key_is_no_other_file(dir.path(), &old.join("ca.crt")).is_err());
        assert!(check_key_is_no_other_file(dir.path(), &old.join("ta.key")).is_err());
        // (an instance's list kept apart, named by its config or its
        // environment file, and the lock beside it)
        let office = dir.path().join("office");
        std::fs::create_dir_all(&office).unwrap();
        let lists = dir.path().join("revocation");
        std::fs::write(
            office.join("config.toml"),
            format!(
                "[security]\nrevocation_list = \"{}\"\n",
                lists.join("office.json").display()
            ),
        )
        .unwrap();
        std::fs::write(
            office.join("environment"),
            format!(
                "COREVPN_REVOCATION_LIST={}\n",
                lists.join("env.json").display()
            ),
        )
        .unwrap();
        assert!(check_key_is_no_other_file(dir.path(), &lists.join("office.json")).is_err());
        assert!(check_key_is_no_other_file(dir.path(), &lists.join("office.json.lock")).is_err());
        assert!(check_key_is_no_other_file(dir.path(), &lists.join("env.json")).is_err());
        // (elsewhere: fine)
        assert!(
            check_key_is_no_other_file(dir.path(), &dir.path().join("ca").join("ca.key")).is_ok()
        );
        assert!(check_key_is_no_other_file(dir.path(), &lists.join("other.json")).is_ok());
        // (a relative one, from its data directory, as the services take it)
        let lab = dir.path().join("lab");
        let lab_data = dir.path().join("lab-data");
        std::fs::create_dir_all(&lab).unwrap();
        std::fs::write(
            lab.join("config.toml"),
            format!("[server]\ndata_dir = \"{}\"\n", lab_data.display()),
        )
        .unwrap();
        std::fs::write(
            lab.join("environment"),
            "COREVPN_REVOCATION_LIST=lab.json\n",
        )
        .unwrap();
        assert!(check_key_is_no_other_file(dir.path(), &lab_data.join("lab.json")).is_err());
        // (one that cannot be told, e.g. a quoted value with text after it:
        // refused, as it may be the key's place)
        std::fs::write(
            lab.join("environment"),
            "COREVPN_REVOCATION_LIST=\"lab.json\" # lab\n",
        )
        .unwrap();
        if !std::path::Path::new("/run/openrc").is_dir() {
            assert!(check_key_is_no_other_file(dir.path(), &dir.path().join("ca.key")).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_made_data_directory_is_left_alone_unless_root() {
        // (as root it goes to the corevpn user; otherwise, as here in
        // tests, nothing changes)
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir(&data).unwrap();
        let before = std::fs::metadata(&data).unwrap();
        let given = give_to_service_user(&data, "corevpn").unwrap();
        if !nix::unistd::geteuid().is_root() {
            assert!(given.is_none());
            use std::os::unix::fs::MetadataExt as _;
            let after = std::fs::metadata(&data).unwrap();
            assert_eq!((before.uid(), before.mode()), (after.uid(), after.mode()));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_to_nothing_refuses_setup_before_anything_is_asked() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        assert!(check_config_path(&config).is_ok(), "none yet");
        std::os::unix::fs::symlink(dir.path().join("managed.toml"), &config).unwrap();
        assert!(check_config_path(&config).is_err(), "a link to nothing");
        std::fs::write(dir.path().join("managed.toml"), "").unwrap();
        assert!(check_config_path(&config).is_ok(), "a link to a file");
    }

    #[test]
    fn services_naming_one_list_otherwise_are_refused_by_setup() {
        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().join("etc");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        let env = |value: String| ServiceEnvironment {
            files: Vec::new(),
            init: Init::Systemd,
            settings: vec![("COREVPN_REVOCATION_LIST".to_string(), Some(value))],
        };
        let full = data_dir.join("l.json").display().to_string();
        let none = |_: &str| None;
        let differ = |server: String| {
            let services = vec![(Role::Server, env(server)), (Role::Web, env(full.clone()))];
            new_pki_locations_with(&config_dir, &data_dir, &services, &none)
                .is_err_and(|e| e.to_string().contains("different"))
        };
        // (written alike: one list; `//` for `/`, or relative, refused,
        // as the init scripts and the upgrade helper refuse them)
        assert!(!differ(full.clone()));
        assert!(differ(format!("{}//l.json", data_dir.display())));
        assert!(differ("l.json".to_string()));
    }

    #[test]
    fn the_file_beside_the_config_is_the_services_only_where_units_are_installed() {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("etc");
        let config = etc.join("config.toml");
        let lab = etc.join("lab/config.toml");
        let (admin, packaged) = (
            dir.path().join("etc-systemd"),
            dir.path().join("lib-systemd"),
        );
        std::fs::create_dir_all(&admin).unwrap();
        std::fs::create_dir_all(&packaged).unwrap();
        let (unit, template) = (
            admin.join("corevpn-server.service"),
            packaged.join("corevpn-server@.service"),
        );
        let lib_unit = packaged.join("corevpn-server.service");
        let units = [unit.to_str().unwrap(), lib_unit.to_str().unwrap()];
        let files =
            |config: &Path| packaged_environment(config, None, &etc, &units).map(|e| e.files);
        // (none installed, e.g. a container, or a link to nothing: none)
        assert_eq!(files(&config), None);
        std::os::unix::fs::symlink(dir.path().join("gone"), &unit).unwrap();
        assert_eq!(files(&config), None);
        std::fs::remove_file(&unit).unwrap();
        // (installed: the file beside the main config, and an instance's
        // beside its own, where the template is installed)
        std::fs::write(&lib_unit, "").unwrap();
        std::fs::write(&template, "").unwrap();
        assert_eq!(files(&config), Some(vec![etc.join("environment")]));
        assert_eq!(files(&lab), Some(vec![etc.join("lab/environment")]));
        // (the main unit masked over the packaged one: none for the main
        // config; an instance's still its own, run from the template)
        std::os::unix::fs::symlink("/dev/null", &unit).unwrap();
        assert_eq!(files(&config), None);
        assert_eq!(files(&lab), Some(vec![etc.join("lab/environment")]));
        std::fs::remove_file(&unit).unwrap();
        // (the template, or the instance's own unit, masked: none for it)
        let template_mask = admin.join("corevpn-server@.service");
        std::os::unix::fs::symlink("/dev/null", &template_mask).unwrap();
        assert_eq!(files(&lab), None);
        assert_eq!(files(&config), Some(vec![etc.join("environment")]));
        std::fs::remove_file(&template_mask).unwrap();
        let lab_mask = admin.join("corevpn-server@lab.service");
        std::os::unix::fs::symlink("/dev/null", &lab_mask).unwrap();
        assert_eq!(files(&lab), None);
        std::fs::remove_file(&lab_mask).unwrap();
        // (no template installed: none for an instance)
        std::fs::remove_file(&template).unwrap();
        assert_eq!(files(&lab), None);
        std::fs::write(&template, "").unwrap();
        // (one named from its directory: as from there)
        assert_eq!(
            packaged_environment(
                Path::new("config.toml"),
                Some(&etc.join("lab")),
                &etc,
                &units
            )
            .map(|e| e.files),
            Some(vec![etc.join("lab/environment")])
        );
        // (a config no packaged unit runs: none)
        assert_eq!(
            packaged_environment(&dir.path().join("staging/config.toml"), None, &etc, &units),
            None
        );
    }

    #[test]
    fn a_leftover_backup_refuses_setup_before_anything_is_asked() {
        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().join("etc");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        // (setup's environment empty: never what the shell running the
        // tests exports, e.g. COREVPN_CA_KEY)
        let none = |_: &str| None;
        let services = services_of(&config_dir.join("config.toml")).unwrap();
        assert!(new_pki_locations_with(&config_dir, &data_dir, &services, &none).is_ok());
        std::fs::write(data_dir.join("ta.key.corevpn-old"), "old").unwrap();
        assert!(new_pki_locations_with(&config_dir, &data_dir, &services, &none).is_err());
    }

    #[test]
    fn a_staged_config_left_behind_stops_setup() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(&config, "").unwrap();
        assert!(check_no_staged_config(&config).is_ok());
        std::fs::write(dir.path().join("config.toml.corevpn-new"), "").unwrap();
        assert!(check_no_staged_config(&config).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_staged_config_keeps_the_old_ones_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let config = ServerConfig::default_config("vpn.example.com");
        let existing = dir.path().join("config.toml");
        let staged = dir.path().join("config.toml.corevpn-new");
        std::fs::write(&existing, "").unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o640)).unwrap();
        // (a loose leftover is never reused)
        std::fs::write(&staged, "old").unwrap();
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o666)).unwrap();
        stage_config(&config, &existing, &staged).unwrap();
        let mode = std::fs::metadata(&staged).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        assert!(
            std::fs::read_to_string(&staged)
                .unwrap()
                .contains("vpn.example.com")
        );
        // (a world-readable old one, with a secret now in it: not by all)
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut secret = config.clone();
        secret.admin.api_key = Some(SecretString::new("k".into()));
        // (with no corevpn group to give the services, or one this user
        // cannot give it: refused)
        let can_give = crate::server::service_group().is_some_and(|g| {
            tempfile::tempfile()
                .and_then(|f| std::os::unix::fs::fchown(&f, None, Some(g)))
                .is_ok()
        });
        if !can_give {
            assert!(stage_config(&secret, &existing, &staged).is_err());
        } else {
            stage_config(&secret, &existing, &staged).unwrap();
            let mode = std::fs::metadata(&staged).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o640);
        }
        // (none yet: 0640 for the corevpn group; without it, 0644, or 0600
        // with an OAuth secret)
        let fresh = dir.path().join("none.toml.corevpn-new");
        stage_config(&config, &dir.path().join("none.toml"), &fresh).unwrap();
        let mode = std::fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, if can_give { 0o640 } else { 0o644 });
    }

    #[test]
    fn another_instances_key_in_use_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("etc");
        let office = etc.join("office");
        std::fs::create_dir_all(&office).unwrap();
        let keys = dir.path().join("ca");
        std::fs::create_dir_all(&keys).unwrap();
        let key = keys.join("office.key");
        let office_data = dir.path().join("office-data");
        std::fs::write(
            office.join("config.toml"),
            format!(
                "[server]\ndata_dir = \"{}\"\n[security]\nca_key = \"{}\"\n",
                office_data.display(),
                key.display()
            ),
        )
        .unwrap();
        let main_data = dir.path().join("main-data");
        // (not there yet: nobody's)
        assert!(check_other_instances_key(&etc, &main_data, &key).is_ok());
        std::fs::write(&key, "k").unwrap();
        assert!(check_other_instances_key(&etc, &main_data, &key).is_err());
        // (that instance's own data directory, set up again: its own key)
        assert!(check_other_instances_key(&etc, &office_data, &key).is_ok());
        // (named by its environment file instead)
        let other = keys.join("other.key");
        std::fs::write(&other, "k").unwrap();
        assert!(check_other_instances_key(&etc, &main_data, &other).is_ok());
        std::fs::write(
            office.join("environment"),
            format!("COREVPN_CA_KEY={}\n", other.display()),
        )
        .unwrap();
        assert!(check_other_instances_key(&etc, &main_data, &other).is_err());
    }

    #[test]
    fn a_shell_command_acts_on_the_places_the_services_use() {
        let mut own = ServerConfig::default_config("vpn.example.com");
        own.server.data_dir = PathBuf::from("/var/lib/corevpn");
        own.security.revocation_list = Some(PathBuf::from(
            "/var/lib/corevpn-revocation/revoked-clients.json",
        ));
        let set = |var: &str| {
            Ok(ServiceValue::Set {
                from: "environment".to_string(),
                value: if var == "COREVPN_CA_KEY" {
                    "/srv/ca/ca.key"
                } else {
                    "/srv/shared/revoked.json"
                }
                .to_string(),
            })
        };
        let none = |_: &str| None;
        let list = |value: &'static str| {
            move |var: &str| (var == "COREVPN_REVOCATION_LIST").then(|| value.into())
        };
        // (set for the services, none in the shell: theirs)
        let mut config = own.clone();
        follow_service_environment_with(&mut config, &own, &set, &none).unwrap();
        assert_eq!(
            config.revocation_list_path(),
            PathBuf::from("/srv/shared/revoked.json")
        );
        assert_eq!(config.ca_key_path(), PathBuf::from("/srv/ca/ca.key"));
        // (the same file in the shell, however spelled)
        let mut config = own.clone();
        follow_service_environment_with(
            &mut config,
            &own,
            &set,
            &list("/srv/shared//revoked.json"),
        )
        .unwrap();
        assert_eq!(
            config.revocation_list_path(),
            PathBuf::from("/srv/shared/revoked.json")
        );
        // (another in the shell: refused)
        let mut config = own.clone();
        assert!(
            follow_service_environment_with(&mut config, &own, &set, &list("/elsewhere.json"))
                .is_err()
        );
        // (unset for the services: the config's own, a shell value naming
        // another file refused, the same one, spelled otherwise, taken)
        let unset = |_: &str| Ok(ServiceValue::Unset);
        let mut config = own.clone();
        config.apply_revocation_list_override(Some("/tmp/test.json".into()));
        assert!(
            follow_service_environment_with(&mut config, &own, &unset, &list("/tmp/test.json"))
                .is_err()
        );
        let mut config = own.clone();
        follow_service_environment_with(&mut config, &own, &unset, &|var| {
            (var == "COREVPN_CA_KEY").then(|| "x/../ca.key".into())
        })
        .unwrap();
        assert_eq!(
            config.ca_key_path(),
            PathBuf::from("/var/lib/corevpn/ca.key")
        );
        // (no init system running it, e.g. a container: the process's own,
        // as loaded, whatever the config says)
        let unknown = |_: &str| Ok(ServiceValue::Unknown);
        let mut config = own.clone();
        config.apply_revocation_list_override(Some("/var/lib/corevpn-revocation/x.json".into()));
        follow_service_environment_with(
            &mut config,
            &own,
            &unknown,
            &list("/var/lib/corevpn-revocation/x.json"),
        )
        .unwrap();
        assert_eq!(
            config.revocation_list_path(),
            PathBuf::from("/var/lib/corevpn-revocation/x.json")
        );
        // (a file that cannot be read: the shell's value, else the config's)
        let unreadable = |_: &str| {
            Ok(ServiceValue::Unreadable {
                file: PathBuf::from("/etc/corevpn/environment"),
            })
        };
        let mut config = own.clone();
        follow_service_environment_with(&mut config, &own, &unreadable, &none).unwrap();
        // (revoke follows the list alone: a CA key this shell names
        // otherwise, or the services' that cannot be read, never stops it)
        let key_elsewhere = |var: &str| (var == "COREVPN_CA_KEY").then(|| "/other/ca.key".into());
        let unclear_key = |var: &str| -> Result<ServiceValue> {
            if var == "COREVPN_CA_KEY" {
                anyhow::bail!("unclear");
            }
            Ok(ServiceValue::Unset)
        };
        follow_service_environment_vars_with(
            &mut config,
            &own,
            &unclear_key,
            &key_elsewhere,
            &["COREVPN_REVOCATION_LIST"],
            &mut |_, _| {},
        )
        .unwrap();
        // (a file the services' value may come from, unreadable here:
        // said to the caller's `warn`, never printed past it)
        let mut said = Vec::new();
        follow_service_environment_vars_with(
            &mut config,
            &own,
            &|_: &str| {
                Ok(ServiceValue::Unreadable {
                    file: PathBuf::from("/etc/corevpn/environment"),
                })
            },
            &|_: &str| None,
            &["COREVPN_REVOCATION_LIST"],
            &mut |problem, access| said.push((problem.to_string(), access)),
        )
        .unwrap();
        assert!(
            said.iter()
                .any(|(s, access)| *access && s.contains("cannot read /etc/corevpn/environment")),
            "{said:?}"
        );
        assert!(
            follow_service_environment_with(&mut config, &own, &unclear_key, &key_elsewhere)
                .is_err()
        );
        assert_eq!(
            config.revocation_list_path(),
            PathBuf::from("/var/lib/corevpn-revocation/revoked-clients.json")
        );
        // (an unclear value: refused, whatever the shell says)
        let unclear = |_: &str| Err(anyhow::anyhow!("unclear"));
        let mut config = own.clone();
        assert!(
            follow_service_environment_with(&mut config, &own, &unclear, &list("/srv/b.json"))
                .is_err()
        );
    }

    #[test]
    fn a_services_environment_reads_its_files_as_their_init_system_does() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        std::fs::write(&a, "COREVPN_CA_KEY=/a\n").unwrap();
        std::fs::write(&b, "COREVPN_CA_KEY=/b\n").unwrap();
        let env = |last_wins, settings: Vec<(String, String)>| ServiceEnvironment {
            files: vec![a.clone(), b.clone()],
            init: if last_wins {
                Init::Systemd
            } else {
                Init::OpenRc
            },
            settings: settings.into_iter().map(|(n, v)| (n, Some(v))).collect(),
        };
        // (each file read by the rules of the init system reading it,
        // never by which one runs here: a blank in an unquoted value is
        // systemd's as written, a command to OpenRC's shell)
        let spaced = dir.path().join("spaced");
        std::fs::write(&spaced, "COREVPN_CA_KEY=/srv/ca key.pem\n").unwrap();
        let read_by = |init| {
            ServiceEnvironment {
                files: vec![spaced.clone()],
                init,
                settings: Vec::new(),
            }
            .value("COREVPN_CA_KEY")
        };
        assert!(matches!(
            read_by(Init::Systemd).unwrap(),
            ServiceValue::Set { value, .. } if value == "/srv/ca key.pem"
        ));
        assert!(read_by(Init::OpenRc).is_err());
        // (no init system running: refused where the two read it
        // otherwise, taken where they agree)
        assert!(read_by(Init::Unknown).is_err());
        // (a comment after a blank: part of the value to systemd, not to
        // the shell; each reads it, otherwise)
        std::fs::write(&spaced, "COREVPN_CA_KEY=/srv/ca.key # note\n").unwrap();
        assert!(read_by(Init::Unknown).is_err());
        std::fs::write(&spaced, "COREVPN_CA_KEY=/srv/ca.key\n").unwrap();
        assert!(matches!(
            read_by(Init::Unknown).unwrap(),
            ServiceValue::Set { value, .. } if value == "/srv/ca.key"
        ));
        let value = |e: &ServiceEnvironment, var: &str| match e.value(var).unwrap() {
            ServiceValue::Set { value, .. } => Some(value),
            _ => None,
        };
        // (systemd: a later file over an earlier one, files over
        // Environment=; OpenRC: the first that sets it)
        assert_eq!(
            value(&env(true, Vec::new()), "COREVPN_CA_KEY").as_deref(),
            Some("/b")
        );
        assert_eq!(
            value(&env(false, Vec::new()), "COREVPN_CA_KEY").as_deref(),
            Some("/a")
        );
        let settings = vec![
            ("COREVPN_CA_KEY".to_string(), "/s".to_string()),
            ("COREVPN_REVOCATION_LIST".to_string(), "/l.json".to_string()),
        ];
        assert_eq!(
            value(&env(true, settings.clone()), "COREVPN_CA_KEY").as_deref(),
            Some("/b")
        );
        assert_eq!(
            value(&env(true, settings), "COREVPN_REVOCATION_LIST").as_deref(),
            Some("/l.json")
        );
        assert_eq!(
            env(true, Vec::new())
                .value("COREVPN_REVOCATION_LIST")
                .unwrap(),
            ServiceValue::Unset
        );
        // (under systemd an empty value in a later file overrides an
        // earlier file's and Environment=; OpenRC's scripts skip it)
        std::fs::write(&b, "COREVPN_CA_KEY=\n").unwrap();
        let settings = vec![("COREVPN_CA_KEY".to_string(), "/s".to_string())];
        assert_eq!(
            value(&env(true, settings), "COREVPN_CA_KEY").as_deref(),
            Some("")
        );
        std::fs::write(&a, "\n").unwrap();
        assert_eq!(
            env(false, Vec::new()).value("COREVPN_CA_KEY").unwrap(),
            ServiceValue::Unset
        );
        std::fs::write(&a, "COREVPN_CA_KEY=/a\n").unwrap();
        // (a value setup cannot read as the services do: an error)
        std::fs::write(&b, "COREVPN_CA_KEY=\"/b\" x\n").unwrap();
        assert!(env(true, Vec::new()).value("COREVPN_CA_KEY").is_err());
        // (one that cannot be read: unknown, unless a file read after it
        // sets it where a later one counts)
        #[cfg(unix)]
        if !nix::unistd::geteuid().is_root() {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::write(&b, "COREVPN_CA_KEY=/b\n").unwrap();
            std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o000)).unwrap();
            assert!(matches!(
                env(false, Vec::new()).value("COREVPN_CA_KEY").unwrap(),
                ServiceValue::Unreadable { .. }
            ));
            assert_eq!(
                value(&env(true, Vec::new()), "COREVPN_CA_KEY").as_deref(),
                Some("/b")
            );
            std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::set_permissions(&b, std::fs::Permissions::from_mode(0o000)).unwrap();
            assert!(matches!(
                env(true, Vec::new()).value("COREVPN_CA_KEY").unwrap(),
                ServiceValue::Unreadable { .. }
            ));
        }
    }

    #[test]
    fn the_ca_key_is_the_web_uis_and_the_list_the_servers_and_both_must_agree() {
        let env = |settings: &[(&str, &str)]| ServiceEnvironment {
            files: Vec::new(),
            init: Init::Systemd,
            settings: settings
                .iter()
                .map(|(n, v)| (n.to_string(), Some(v.to_string())))
                .collect(),
        };
        let server = env(&[("COREVPN_REVOCATION_LIST", "/l.json")]);
        let web = env(&[
            ("COREVPN_CA_KEY", "/ca/ca.key"),
            ("COREVPN_REVOCATION_LIST", "/l.json"),
        ]);
        let set = |v: Result<ServiceValue>| match v.unwrap() {
            ServiceValue::Set { value, .. } => Some(value),
            _ => None,
        };
        // (a key on the web UI's unit alone: the web UI's)
        assert_eq!(
            set(roles_value(Some(&server), Some(&web), "COREVPN_CA_KEY")).as_deref(),
            Some("/ca/ca.key")
        );
        assert_eq!(
            set(roles_value(
                Some(&server),
                Some(&web),
                "COREVPN_REVOCATION_LIST"
            ))
            .as_deref(),
            Some("/l.json")
        );
        // (one named relative to the data directory, the other in full:
        // refused, as the init scripts and the upgrade helper refuse it)
        let relative = env(&[("COREVPN_REVOCATION_LIST", "l.json")]);
        let full = env(&[("COREVPN_REVOCATION_LIST", "/d/l.json")]);
        assert!(roles_value(Some(&relative), Some(&full), "COREVPN_REVOCATION_LIST").is_err());
        // (nor `//` for `/`, which a path comparison would take as one)
        let doubled = env(&[("COREVPN_REVOCATION_LIST", "/d//l.json")]);
        assert!(roles_value(Some(&doubled), Some(&full), "COREVPN_REVOCATION_LIST").is_err());
        // (a list the web UI records elsewhere: refused)
        let elsewhere = env(&[("COREVPN_REVOCATION_LIST", "/other.json")]);
        assert!(roles_value(Some(&server), Some(&elsewhere), "COREVPN_REVOCATION_LIST").is_err());
        let unset = env(&[]);
        assert!(roles_value(Some(&unset), Some(&elsewhere), "COREVPN_REVOCATION_LIST").is_err());
        // (one service alone: its own)
        assert_eq!(
            set(roles_value(Some(&server), None, "COREVPN_REVOCATION_LIST")).as_deref(),
            Some("/l.json")
        );
        assert_eq!(
            roles_value(None, None, "COREVPN_CA_KEY").unwrap(),
            ServiceValue::Unknown
        );
    }

    #[test]
    fn setup_follows_what_a_units_drop_in_sets() {
        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().join("etc");
        let data_dir = dir.path().join("data");
        let ca_dir = dir.path().join("ca");
        for d in [&config_dir, &data_dir, &ca_dir] {
            std::fs::create_dir_all(d).unwrap();
        }
        let key = ca_dir.join("ca.key").display().to_string();
        // (on the web UI's unit alone: the server's sets nothing)
        let services = vec![
            (
                Role::Server,
                ServiceEnvironment {
                    files: Vec::new(),
                    init: Init::Systemd,
                    settings: Vec::new(),
                },
            ),
            (
                Role::Web,
                ServiceEnvironment {
                    files: Vec::new(),
                    init: Init::Systemd,
                    settings: vec![("COREVPN_CA_KEY".to_string(), Some(key.clone()))],
                },
            ),
        ];
        let none = |_: &str| None;
        let err = new_pki_locations_with(&config_dir, &data_dir, &services, &none)
            .unwrap_err()
            .to_string();
        assert!(err.contains("Environment="), "{err}");
        let other = |var: &str| (var == "COREVPN_CA_KEY").then(|| "/elsewhere/ca.key".into());
        assert!(new_pki_locations_with(&config_dir, &data_dir, &services, &other).is_err());
        let same = |var: &str| (var == "COREVPN_CA_KEY").then(|| key.clone().into());
        let locations = new_pki_locations_with(&config_dir, &data_dir, &services, &same).unwrap();
        assert_eq!(locations.ca_key.as_deref(), Some(Path::new(&key)));
        // (the key there, the replaced config's services' by their unit
        // alone, for another data directory: refused, never replaced)
        std::fs::write(&key, "k").unwrap();
        std::fs::write(
            config_dir.join("config.toml"),
            format!(
                "[server]\ndata_dir = \"{}\"\n",
                dir.path().join("old").display()
            ),
        )
        .unwrap();
        assert!(new_pki_locations_with(&config_dir, &data_dir, &services, &same).is_err());
    }

    #[test]
    fn an_unclear_service_environment_never_takes_the_configs_place() {
        let set = || {
            Ok(ServiceValue::Set {
                from: "f".to_string(),
                value: "/l.json".to_string(),
            })
        };
        assert!(matches!(
            guarded_value(false, false, "COREVPN_REVOCATION_LIST", set),
            Ok(ServiceValue::Set { .. })
        ));
        assert_eq!(
            guarded_value(true, true, "COREVPN_REVOCATION_LIST", set).unwrap(),
            ServiceValue::Unknown
        );
        assert!(guarded_value(true, false, "COREVPN_REVOCATION_LIST", set).is_err());
        // (advice by the error's kind)
        let problem = |kind| {
            environment_problem(
                &anyhow::Error::new(std::io::Error::new(kind, "x")).context("Cannot tell"),
            )
        };
        assert!(problem(std::io::ErrorKind::InvalidData).contains("plain `NAME=value` lines"));
        assert!(problem(std::io::ErrorKind::PermissionDenied).contains("root"));
        let other = problem(std::io::ErrorKind::Other);
        assert!(
            !other.contains("NAME=value") && !other.contains("root"),
            "{other}"
        );
    }

    #[test]
    fn an_absolute_data_dir_never_reads_the_current_directory() {
        // (one that is gone, read never for an absolute data_dir, and for
        // a relative one refused, as where it names cannot be told; never
        // the process's own, which other tests share)
        let gone = || Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        data_dir_clear_with(Path::new("/var/lib/corevpn"), gone).unwrap();
        assert!(data_dir_clear_with(Path::new("var/lib/corevpn"), gone).is_err());
        data_dir_clear_with(Path::new("var/lib/corevpn"), || Ok(PathBuf::from("/"))).unwrap();
    }

    #[test]
    fn a_relative_data_dir_is_refused_away_from_the_services_directory() {
        let rel = Path::new("var/lib/corevpn");
        assert!(data_dir_clear_from(rel, Path::new("/root")).is_err());
        data_dir_clear_from(rel, Path::new("/")).unwrap();
        data_dir_clear_from(Path::new("/var/lib/corevpn"), Path::new("/root")).unwrap();
    }

    #[test]
    fn the_server_user_is_that_of_the_service_running_the_config() {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("corevpn");
        let confd = dir.path().join("conf.d");
        let initd = dir.path().join("init.d");
        for d in [&etc, &confd, &initd] {
            std::fs::create_dir_all(d).unwrap();
        }
        let main = etc.join("config.toml");
        let alt = etc.join("alt.toml");
        std::fs::write(&main, "").unwrap();
        std::fs::write(&alt, "").unwrap();
        let user = |config: &Path| openrc_server_user(config, &etc, &confd, &initd).unwrap();
        // (the main server's)
        std::fs::write(confd.join("corevpn-server"), "COREVPN_USER=a\n").unwrap();
        assert_eq!(user(&main).as_deref(), Some("a"));
        // (the main config run by an instance whose own COREVPN_CONFIG is
        // empty, the server running another)
        std::fs::write(
            confd.join("corevpn-server"),
            format!("COREVPN_CONFIG={}\nCOREVPN_USER=a\n", alt.display()),
        )
        .unwrap();
        std::fs::write(initd.join("corevpn-server.office"), "").unwrap();
        std::fs::write(
            confd.join("corevpn-server.office"),
            "COREVPN_CONFIG=\nCOREVPN_USER=b\n",
        )
        .unwrap();
        assert_eq!(user(&main).as_deref(), Some("b"));
        assert_eq!(user(&alt).as_deref(), Some("a"));
        // (an instance clearing its own COREVPN_USER: the default)
        std::fs::write(
            confd.join("corevpn-server.office"),
            "COREVPN_CONFIG=\nCOREVPN_USER=\n",
        )
        .unwrap();
        assert_eq!(user(&main), None);
        // (inheriting it: the server's)
        std::fs::write(confd.join("corevpn-server.office"), "COREVPN_CONFIG=\n").unwrap();
        assert_eq!(user(&main).as_deref(), Some("a"));
        // (another instance's unclear conf.d: skipped, office still found)
        std::fs::write(initd.join("corevpn-server.lab"), "").unwrap();
        std::fs::write(
            confd.join("corevpn-server.lab"),
            "COREVPN_CONFIG=/srv/$X/a/config.toml\n",
        )
        .unwrap();
        assert_eq!(user(&main).as_deref(), Some("a"));
        // (and said when nothing else runs the config: it may be lab's)
        let other = etc.join("other.toml");
        std::fs::write(&other, "").unwrap();
        assert!(openrc_server_user(&other, &etc, &confd, &initd).is_err());
    }

    #[test]
    fn a_config_is_matched_to_the_unit_running_it() {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("corevpn");
        std::fs::create_dir_all(etc.join("site2")).unwrap();
        assert_eq!(
            systemd_unit_of(&etc.join("config.toml"), &etc, Role::Server).as_deref(),
            Some("corevpn-server.service")
        );
        assert_eq!(
            systemd_unit_of(&etc.join("site2/./config.toml"), &etc, Role::Server).as_deref(),
            Some("corevpn-server@site2.service")
        );
        assert_eq!(
            systemd_unit_of(&etc.join("site2/../site2/config.toml"), &etc, Role::Server).as_deref(),
            Some("corevpn-server@site2.service")
        );
        assert_eq!(
            systemd_unit_of(&dir.path().join("config.toml"), &etc, Role::Server),
            None
        );
        // (the web UI's for the main config; an instance's server for both)
        assert_eq!(
            systemd_unit_of(&etc.join("config.toml"), &etc, Role::Web).as_deref(),
            Some("corevpn-web.service")
        );
        assert_eq!(
            systemd_unit_of(&etc.join("site2/config.toml"), &etc, Role::Web).as_deref(),
            Some("corevpn-server@site2.service")
        );
        // (a relative path, made absolute from where it is run)
        assert_eq!(
            systemd_unit_of(
                &absolute_from(Path::new("config.toml"), &etc.join("site2")),
                &etc,
                Role::Server
            )
            .as_deref(),
            Some("corevpn-server@site2.service")
        );
        assert_eq!(
            absolute_from(Path::new("/a/config.toml"), &etc),
            PathBuf::from("/a/config.toml")
        );
    }

    #[cfg(unix)]
    #[test]
    fn openrc_services_read_the_files_their_scripts_read() {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("corevpn");
        let confd = dir.path().join("conf.d");
        let initd = dir.path().join("init.d");
        let cm = dir.path().join("cm");
        for d in [&etc, &confd, &initd, &cm, &etc.join("site2")] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(cm.join("config.toml"), "").unwrap();
        std::os::unix::fs::symlink(cm.join("config.toml"), etc.join("config.toml")).unwrap();
        std::fs::write(etc.join("site2/config.toml"), "").unwrap();
        std::fs::write(initd.join("corevpn-server.site2"), "").unwrap();
        std::fs::write(
            confd.join("corevpn-server.site2"),
            format!(
                "COREVPN_CONFIG={}\n",
                etc.join("site2/config.toml").display()
            ),
        )
        .unwrap();
        let files = |config: &Path| {
            openrc_service_environment(config, Role::Server, &etc, &confd, &initd)
                .unwrap()
                .map(|e| e.files)
        };
        // (the main one, by the link's target: the environment file beside
        // the name the service is given, then its conf.d)
        assert_eq!(
            files(&cm.join("config.toml")),
            Some(vec![etc.join("environment"), confd.join("corevpn-server")])
        );
        // (an instance: its environment file alone)
        assert_eq!(
            files(&etc.join("site2/config.toml")),
            Some(vec![etc.join("site2/environment")])
        );
        // (one no service runs)
        assert_eq!(files(&dir.path().join("other.toml")), None);
        // (the web UI: the environment file, then its own conf.d)
        assert_eq!(
            openrc_service_environment(&cm.join("config.toml"), Role::Web, &etc, &confd, &initd)
                .unwrap()
                .map(|e| e.files),
            Some(vec![etc.join("environment"), confd.join("corevpn-web")])
        );
        // (the web UI's conf.d naming another config: no web UI's
        // environment for this one, never compared with the server's)
        std::fs::write(
            confd.join("corevpn-web"),
            "COREVPN_CONFIG=/elsewhere/web.toml\n",
        )
        .unwrap();
        assert_eq!(
            openrc_service_environment(&cm.join("config.toml"), Role::Web, &etc, &confd, &initd)
                .unwrap()
                .map(|e| e.files),
            None
        );
        std::fs::remove_file(confd.join("corevpn-web")).unwrap();
        // (an instance's, either role: its environment file alone)
        assert_eq!(
            openrc_service_environment(
                &etc.join("site2/config.toml"),
                Role::Web,
                &etc,
                &confd,
                &initd
            )
            .unwrap()
            .map(|e| e.files),
            Some(vec![etc.join("site2/environment")])
        );
        // (another instance's conf.d that cannot be read as the scripts
        // do: no stop for this one, known to run it; a stop for a config
        // no known service runs)
        std::fs::write(initd.join("corevpn-server.a"), "").unwrap();
        std::fs::write(
            confd.join("corevpn-server.a"),
            "COREVPN_CONFIG=/srv/$X/a/config.toml\n",
        )
        .unwrap();
        assert_eq!(
            files(&etc.join("site2/config.toml")),
            Some(vec![etc.join("site2/environment")])
        );
        assert!(
            openrc_service_environment(
                &dir.path().join("other.toml"),
                Role::Server,
                &etc,
                &confd,
                &initd
            )
            .is_err()
        );
        std::fs::remove_file(confd.join("corevpn-server.a")).unwrap();
        // (an instance's own empty COREVPN_CONFIG: the main config, as
        // OpenRC sources its conf.d after the server's, never the server's)
        let alt = dir.path().join("alt.toml");
        std::fs::write(&alt, "").unwrap();
        std::fs::write(
            confd.join("corevpn-server"),
            format!("COREVPN_CONFIG={}\n", alt.display()),
        )
        .unwrap();
        std::fs::write(initd.join("corevpn-server.office"), "").unwrap();
        std::fs::write(confd.join("corevpn-server.office"), "COREVPN_CONFIG=\"\"\n").unwrap();
        // (office runs the main config, its environment file alone)
        assert_eq!(
            files(&cm.join("config.toml")),
            Some(vec![etc.join("environment")])
        );
        std::fs::write(confd.join("corevpn-server"), "").unwrap();
        std::fs::remove_file(initd.join("corevpn-server.office")).unwrap();
        std::fs::remove_file(confd.join("corevpn-server.office")).unwrap();
        // (a relative COREVPN_CONFIG from `/`, as openrc-run runs it)
        let site2 = etc.join("site2/config.toml");
        std::fs::write(
            confd.join("corevpn-server.site2"),
            format!(
                "COREVPN_CONFIG={}\n",
                site2.strip_prefix("/").unwrap().display()
            ),
        )
        .unwrap();
        assert_eq!(files(&site2), Some(vec![etc.join("site2/environment")]));
        // (the web UI's conf.d that cannot be read as its script does: the
        // main config's web UI refused, never given the server's; an
        // instance's too, as that conf.d may run the web UI on it and set
        // its CA key; the instance's server still its own)
        std::fs::write(
            confd.join("corevpn-web"),
            "COREVPN_CONFIG=/srv/$X/w/config.toml\n",
        )
        .unwrap();
        assert!(
            openrc_service_environment(&cm.join("config.toml"), Role::Web, &etc, &confd, &initd)
                .is_err()
        );
        assert!(openrc_service_environment(&site2, Role::Web, &etc, &confd, &initd).is_err());
        assert_eq!(files(&site2), Some(vec![etc.join("site2/environment")]));
        std::fs::remove_file(confd.join("corevpn-web")).unwrap();
        // (the server's COREVPN_CONFIG that cannot be read as the services
        // do: the main config refused, as it may run it; an instance its
        // own conf.d names is still its own)
        std::fs::write(
            confd.join("corevpn-server"),
            "COREVPN_CONFIG=/srv/$X/a/config.toml\n",
        )
        .unwrap();
        let err =
            openrc_service_environment(&cm.join("config.toml"), Role::Server, &etc, &confd, &initd)
                .unwrap_err();
        // (its kind kept, for the advice)
        assert!(
            environment_problem(&err).contains("plain `NAME=value` lines"),
            "{err:#}"
        );
        // (a file read otherwise than the services read it: never taken
        // for only this user's lack of access)
        assert!(!access_problem(&err));
        let denied =
            anyhow::Error::from(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
                .context("cannot read it");
        assert!(access_problem(&denied));
        assert_eq!(files(&site2), Some(vec![etc.join("site2/environment")]));
    }

    #[test]
    fn systemds_environment_settings_are_read_as_it_prints_them() {
        assert_eq!(
            parse_systemd_environment("A=1 \"COREVPN_CA_KEY=/srv/a b/ca.key\" C=x\\\"y\n"),
            vec![
                ("A".to_string(), Some("1".to_string())),
                (
                    "COREVPN_CA_KEY".to_string(),
                    Some("/srv/a b/ca.key".to_string())
                ),
                ("C".to_string(), Some("x\"y".to_string())),
            ]
        );
        assert!(parse_systemd_environment("\n").is_empty());
        // (a C escape, e.g. a tab: never read as the letter after it)
        assert_eq!(
            parse_systemd_environment("\"COREVPN_CA_KEY=/srv/ca\\tkeys/ca.key\" B=\\x41"),
            vec![
                ("COREVPN_CA_KEY".to_string(), None),
                ("B".to_string(), None),
            ]
        );
        let env = ServiceEnvironment {
            files: Vec::new(),
            init: Init::Systemd,
            settings: parse_systemd_environment("\"COREVPN_CA_KEY=/srv/ca\\tkeys/ca.key\""),
        };
        assert!(env.value("COREVPN_CA_KEY").is_err());
        assert_eq!(
            env.value("COREVPN_REVOCATION_LIST").unwrap(),
            ServiceValue::Unset
        );
    }

    #[test]
    fn a_ca_key_no_web_ui_reads_is_never_taken_from_the_servers_confd() {
        let dir = tempfile::tempdir().unwrap();
        let environment = dir.path().join("environment");
        let confd = dir.path().join("corevpn-server");
        std::fs::write(&environment, "").unwrap();
        std::fs::write(
            &confd,
            "COREVPN_CA_KEY=/srv/old/ca.key\nCOREVPN_REVOCATION_LIST=/srv/r.json\n",
        )
        .unwrap();
        let server = ServiceEnvironment {
            files: vec![environment, confd],
            init: Init::OpenRc,
            settings: Vec::new(),
        };
        let set = |v: ServiceValue| match v {
            ServiceValue::Set { value, .. } => Some(value),
            _ => None,
        };
        assert_eq!(
            set(roles_value(Some(&server), None, "COREVPN_CA_KEY").unwrap()),
            None
        );
        // (setup's reading the same: never the server's conf.d's)
        assert_eq!(
            services_values(&[(Role::Server, server.clone())], "COREVPN_CA_KEY").unwrap(),
            vec![None]
        );
        // (the server's own, the revocation list, still read there)
        assert_eq!(
            set(roles_value(Some(&server), None, "COREVPN_REVOCATION_LIST").unwrap()).as_deref(),
            Some("/srv/r.json")
        );
    }

    #[test]
    fn a_web_ui_runs_only_where_enabled_or_running() {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("etc");
        std::fs::create_dir(&etc).unwrap();
        let main = etc.join("config.toml");
        let show = |state: &'static str, active: &'static str| {
            move |_: &str, property: &str| match property {
                "LoadState" => Some("loaded".to_string()),
                "UnitFileState" => Some(state.to_string()),
                "ActiveState" => Some(active.to_string()),
                _ => None,
            }
        };
        assert!(!systemd_web_runs(
            &main,
            &etc,
            &show("disabled", "inactive")
        ));
        assert!(systemd_web_runs(&main, &etc, &show("enabled", "inactive")));
        // (pulled in otherwise, e.g. by Also= or a generator)
        assert!(systemd_web_runs(&main, &etc, &show("indirect", "inactive")));
        assert!(!systemd_web_runs(&main, &etc, &show("masked", "inactive")));
        assert!(systemd_web_runs(&main, &etc, &show("disabled", "active")));
        assert!(!systemd_web_runs(
            &etc.join("site2/config.toml"),
            &etc,
            &show("enabled", "active")
        ));
        // (OpenRC: in a runlevel or started, copies too, by their conf.d)
        let confd = dir.path().join("conf.d");
        let initd = dir.path().join("init.d");
        let levels = dir.path().join("runlevels");
        let started = dir.path().join("started");
        for d in [&confd, &initd, &levels.join("default"), &started] {
            std::fs::create_dir_all(d).unwrap();
        }
        let runs = |config: &Path| openrc_web_runs(config, &etc, &confd, &initd, &levels, &started);
        std::fs::write(initd.join("corevpn-web"), "").unwrap();
        assert!(!runs(&main));
        std::fs::write(levels.join("default/corevpn-web"), "").unwrap();
        assert!(runs(&main));
        let site2 = etc.join("site2/config.toml");
        assert!(!runs(&site2));
        std::fs::write(initd.join("corevpn-web.site2"), "").unwrap();
        std::fs::write(
            confd.join("corevpn-web.site2"),
            format!("COREVPN_CONFIG={}\n", site2.display()),
        )
        .unwrap();
        assert!(!runs(&site2));
        std::fs::write(started.join("corevpn-web.site2"), "").unwrap();
        assert!(runs(&site2));
        // (a copy without its own conf.d: the main one's, which OpenRC
        // loads for it too)
        std::fs::remove_file(confd.join("corevpn-web.site2")).unwrap();
        assert!(!runs(&site2));
        std::fs::write(
            confd.join("corevpn-web"),
            format!("COREVPN_CONFIG={}\n", site2.display()),
        )
        .unwrap();
        assert!(runs(&site2));
        // (a copy's own empty value: the script's default, the main config,
        // never the main one's conf.d's)
        // (the main web UI, which runs site2 here, out of its runlevel: the
        // copy alone counts)
        std::fs::remove_file(levels.join("default/corevpn-web")).unwrap();
        std::fs::write(confd.join("corevpn-web.site2"), "COREVPN_CONFIG=\n").unwrap();
        assert!(!runs(&site2));
        assert!(runs(&main));
        std::fs::remove_file(confd.join("corevpn-web.site2")).unwrap();
        std::fs::write(levels.join("default/corevpn-web"), "").unwrap();
        // (the main one's conf.d naming another config: not this one)
        std::fs::write(
            confd.join("corevpn-web"),
            "COREVPN_CONFIG=/elsewhere.toml\n",
        )
        .unwrap();
        assert!(!runs(&main));
    }

    #[test]
    fn the_instance_template_runs_its_name_as_written() {
        // (systemd_unit_of and the upgrade helper name the unit of
        // ETC/NAME by NAME unescaped: right only while the template's
        // paths use %i, never %I, which would undo escaping)
        let unit = include_str!("../../../packaging/systemd/corevpn-server@.service");
        assert!(
            unit.contains("--config /etc/corevpn/%i/config.toml"),
            "{unit}"
        );
        assert!(
            unit.contains("EnvironmentFile=-/etc/corevpn/%i/environment"),
            "{unit}"
        );
        assert!(!unit.contains("%I"), "{unit}");
        assert_eq!(
            systemd_unit_of(
                Path::new("/etc/corevpn/site-a/config.toml"),
                Path::new("/etc/corevpn"),
                Role::Server
            )
            .as_deref(),
            Some("corevpn-server@site-a.service")
        );
    }

    #[test]
    fn the_ca_key_note_is_told_except_for_a_kubernetes_secret() {
        let data = Path::new("/tmp/pki");
        let note = key_place_note(&data.join("ca.key"), data);
        assert!(
            note.as_deref()
                .is_some_and(|n| n.contains("/tmp/pki/ca.key")),
            "{note:?}"
        );
        assert!(key_place_note(Path::new("/var/lib/corevpn-ca/ca.key"), data).is_none());
        let locations = PkiLocations {
            ca_key: None,
            revocation_list: None,
            key_note: note,
        };
        assert!(shown_key_note(&locations, false).is_some());
        assert!(shown_key_note(&locations, true).is_none());
    }

    #[test]
    fn setups_next_steps_for_kubernetes_load_the_secret_never_start_here() {
        let text = |lines: Vec<(StepLine, &str)>| {
            lines.iter().map(|(_, t)| *t).collect::<Vec<_>>().join("\n")
        };
        // (in its throwaway container too: never Compose's steps)
        for container in [false, true] {
            let k8s = text(next_steps(false, false, container, true));
            assert!(
                k8s.contains("Secret") && k8s.contains("Helm notes"),
                "{k8s}"
            );
            assert!(
                !k8s.contains("docker compose") && !k8s.contains(".env"),
                "{k8s}"
            );
            assert!(!k8s.contains("systemctl") && !k8s.contains("sudo"), "{k8s}");
        }
        // (otherwise as the host runs them: Compose's from a container)
        let compose = text(next_steps(false, false, true, false));
        assert!(compose.contains("docker compose up -d"), "{compose}");
        let systemd = next_steps(true, false, false, false);
        assert!(systemd.contains(&(
            StepLine::Command,
            "sudo systemctl enable --now corevpn-server corevpn-web"
        )));
        assert!(systemd.contains(&(StepLine::Command, CLIENT_STEP)));
    }

    #[test]
    fn setups_next_steps_start_both_services_as_the_host_runs_them() {
        assert!(
            start_steps(true, false, false)[0]
                .contains("systemctl enable --now corevpn-server corevpn-web")
        );
        // (the password said first, as text, never among the commands, a
        // container's for the Docker host's .env)
        for (init, container) in [(true, false), (true, true), (false, false), (false, true)] {
            let note = start_note(init, container);
            assert!(
                note.contains("COREVPN_ADMIN_PASSWORD") && note.contains("COREVPN_WEB_CSRF_KEY"),
                "{init} {container}"
            );
        }
        assert!(start_note(false, true).contains(".env"));
        for steps in [
            start_steps(true, false, false),
            start_steps(false, true, false),
        ] {
            assert!(steps.iter().all(|s| s.starts_with("sudo ")), "{steps:?}");
        }
        // (a client config: saved only once issued, private, never over
        // an existing file; on the Docker host, through the web UI's
        // container, where no init system runs)
        for (step, issuer) in [
            (CLIENT_STEP, "sudo corevpn-server client"),
            (
                CONTAINER_CLIENT_STEP,
                "docker compose exec -T corevpn-web corevpn-server client",
            ),
            (
                GHOST_CLIENT_STEP,
                "docker compose -f docker-compose.ghost.yaml run --rm -T corevpn-admin client",
            ),
        ] {
            let refuse = step.find("[ ! -e user.ovpn ]").unwrap();
            // (said, never a silent failure)
            assert!(step.contains("user.ovpn exists"), "{step}");
            let issue = step.find(issuer).unwrap();
            let save = step.find("> user.ovpn").unwrap();
            assert!(refuse < issue && issue < save, "{step}");
            assert!(step.contains("set -C") && step.contains("umask 077"));
            // (one subshell: the config never left in the admin's shell)
            assert!(step.starts_with('(') && step.ends_with(')'));
        }
        // (here, through an init system or with none outside a container,
        // e.g. runit; on the Docker host only from a container)
        for (init, container) in [(true, false), (true, true), (false, false)] {
            assert_eq!(client_steps(init, container), (None, vec![CLIENT_STEP]));
        }
        let (place, steps) = client_steps(false, true);
        // (introducing the commands after it)
        assert!(place.is_some_and(|p| p.ends_with(':')), "{place:?}");
        assert!(
            place.is_some_and(|p| p.contains("Docker host")),
            "{place:?}"
        );
        assert_eq!(steps, vec![CONTAINER_CLIENT_STEP, GHOST_CLIENT_STEP]);
        let openrc = start_steps(false, true, false).concat();
        assert!(openrc.contains("rc-update add corevpn-web"), "{openrc}");
        assert!(openrc.contains("rc-service corevpn-web start"), "{openrc}");
        // (a container: as its deployment does; a host with neither, e.g.
        // runit: both services through it, never Docker)
        // (either Compose file: the ghost one never started as the other)
        let container = start_steps(false, false, true);
        assert_eq!(
            container,
            [
                "docker compose up -d",
                "docker compose -f docker-compose.ghost.yaml up -d"
            ]
        );
        let container = container.concat();
        let host = start_steps(false, false, false).concat();
        assert!(host.contains("corevpn-server run --config"), "{host}");
        assert!(host.contains("corevpn-server web --config"), "{host}");
        for none in [&container, &host] {
            assert!(
                !none.contains("systemctl") && !none.contains("rc-service"),
                "{none}"
            );
        }
        assert!(!host.contains("docker"), "{host}");
    }
}

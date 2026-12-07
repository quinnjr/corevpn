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
struct PkiLocations {
    ca_key: Option<PathBuf>,
    revocation_list: Option<PathBuf>,
}

/// Whether `key` is the revocation list `list` or its lock file
fn key_is_list(key: &Path, list: &Path) -> bool {
    // (named as RevocationList names it)
    let lock = list.with_extension("json.lock");
    corevpn_config::server::same_place(key, list) || corevpn_config::server::same_place(key, &lock)
}

/// Whether `key` is in `data_dir`, both resolved (a relative or linked
/// spelling of either, or `..`, as the kernel opens them)
fn key_in_data_dir(key: &Path, data_dir: &Path) -> bool {
    // (its directory resolved, never its own name: a link planted at it is
    // still in the data directory)
    use corevpn_config::server::joined;
    let (Some(dir), Some(name)) = (key.parent(), key.file_name()) else {
        return false;
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    joined(dir, Path::new("."))
        .join(name)
        .starts_with(joined(data_dir, Path::new(".")))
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
        let dir = config.parent().unwrap_or(config_dir);
        let mut env_files = vec![dir.join("environment")];
        // (the OpenRC services' conf.d files, only where they apply, as
        // new_pki_locations reads them)
        if config == &config_dir.join("config.toml")
            && config_dir == Path::new("/etc/corevpn")
            && Path::new("/run/openrc").is_dir()
        {
            env_files.push(PathBuf::from("/etc/conf.d/corevpn-server"));
            env_files.push(PathBuf::from("/etc/conf.d/corevpn-web"));
        }
        let mut lists = Vec::new();
        // (a relative value from its data directory, as the services take it)
        // (one that cannot be told is refused: it may be the key's place)
        let data_dir = ServerConfig::data_dir_and_ca_key_of(config)
            .map_err(anyhow::Error::msg)?
            .map_or_else(
                || ServerConfig::default_config("").server.data_dir,
                |(dir, _)| dir,
            );
        // (each file's: the server and web UI may take it from different
        // ones)
        for file in &env_files {
            if let Some((_, list)) =
                service_env_value(std::slice::from_ref(file), "COREVPN_REVOCATION_LIST")?
            {
                if !list.is_empty() {
                    lists.push(data_dir.join(list));
                }
            }
        }
        lists.extend(ServerConfig::revocation_list_of(config).map_err(anyhow::Error::msg)?);
        for list in lists {
            if is_key(&list) || is_key(&list.with_extension("json.lock")) {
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

/// The user the VPN server runs as, as its init system says (as the
/// upgrade helper's server_user_of reads it): OpenRC's `COREVPN_USER` in
/// /etc/conf.d/corevpn-server; systemd's `User=` (a drop-in's included),
/// root for a loaded unit without one; else the packages' `corevpn`
fn server_user() -> Result<String> {
    if Path::new("/run/openrc").is_dir() {
        // (a conf.d it cannot read: said, never guessed)
        if let Some((_, user)) = service_env_value(
            &[PathBuf::from("/etc/conf.d/corevpn-server")],
            "COREVPN_USER",
        )? {
            return Ok(user);
        }
    } else if Path::new("/run/systemd/system").is_dir() {
        let shown = std::process::Command::new("systemctl")
            .args([
                "show",
                "-p",
                "LoadState",
                "-p",
                "User",
                "corevpn-server.service",
            ])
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
        let from_env = service_env_value(&[instance.join("environment")], "COREVPN_CA_KEY")?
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

/// For a command run from a shell on `config_path` (e.g. `revoke`,
/// `client`): the CA key and revocation list the services use, so it acts
/// on the files they read: their environment files' (the one beside the
/// config, by the name it is used by, a link's own; under OpenRC, for the
/// main config, the server's conf.d file after it) over the config's own,
/// as the services take them. One this shell's environment sets to another
/// file is refused; where the environment files cannot be read (e.g. run as
/// the web UI's user), only the shell's value says where the services'
/// is, and without one this is refused.
pub(crate) fn follow_service_environment(
    config_path: &Path,
    config: &mut ServerConfig,
) -> Result<()> {
    let dir = match config_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let config_dir = std::fs::canonicalize(&dir).unwrap_or(dir);
    let mut files = vec![config_dir.join("environment")];
    if config_dir == Path::new("/etc/corevpn") && Path::new("/run/openrc").is_dir() {
        files.push(PathBuf::from("/etc/conf.d/corevpn-server"));
    }
    let own = ServerConfig::load_as_written(config_path)
        .with_context(|| format!("Failed to load config from {:?}", config_path))?;
    follow_service_environment_with(&files, config, &own, &|var| std::env::var_os(var))
}

/// [`follow_service_environment`], with the services' `files`, the config
/// as written (`own`) and this shell's environment given by `env`
fn follow_service_environment_with(
    files: &[PathBuf],
    config: &mut ServerConfig,
    own: &ServerConfig,
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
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
    for var in ["COREVPN_CA_KEY", "COREVPN_REVOCATION_LIST"] {
        let shell = env(var).filter(|v| !v.is_empty());
        // (the services': their environment files' over the config's own)
        let mut services = own.clone();
        match service_env_value(files, var) {
            Ok(Some((_, value))) => set(&mut services, var, Some(value.into())),
            Ok(None) => {}
            // (unreadable here: the shell's value, given as the services')
            Err(_) if shell.is_some() => {
                set(config, var, shell);
                continue;
            }
            Err(e) => {
                return Err(e.context(format!(
                    "Cannot tell where the services' {var} is: run this as root, or \
                     set {var} to the place the services use"
                )));
            }
        }
        if let Some(shell) = shell {
            let mut from_shell = own.clone();
            set(&mut from_shell, var, Some(shell));
            if place(&from_shell, var) != place(&services, var) {
                anyhow::bail!(
                    "{var} names {} here, but the services use {}: unset it, or \
                     make them the same",
                    place(&from_shell, var).display(),
                    place(&services, var).display()
                );
            }
        }
        if is_key(var) {
            config.security.ca_key = services.security.ca_key.clone();
        } else {
            config.security.revocation_list = services.security.revocation_list.clone();
        }
    }
    Ok(())
}

/// The value a service reading `files` in order gets for `var` (the first
/// that sets it), with that file. One that cannot be read may set it: an
/// error, not "unset".
fn service_env_value(files: &[PathBuf], var: &str) -> Result<Option<(PathBuf, String)>> {
    for file in files {
        let value = corevpn_config::server::env_file_value(file, var).map_err(|e| {
            anyhow::anyhow!(
                "Cannot tell what {} sets {var} to for the services ({e}): fix that \
                 (or run this as a user that can read it, e.g. root)",
                file.display()
            )
        })?;
        if let Some(value) = value {
            return Ok(Some((file.clone(), value)));
        }
    }
    Ok(None)
}

/// Where `setup` puts a new PKI in `data_dir`'s CA key and revocation list:
/// where COREVPN_CA_KEY and COREVPN_REVOCATION_LIST say, else where the
/// config being replaced (in `config_dir`) put them for this data directory
/// (e.g. the packaged /var/lib/corevpn-ca, which only the web UI's user can
/// read). Refuses when the services' environment files set them otherwise.
fn new_pki_locations(config_dir: &Path, data_dir: &Path) -> Result<PkiLocations> {
    new_pki_locations_with(config_dir, data_dir, &|var| std::env::var_os(var))
}

/// [`new_pki_locations`], with setup's environment given by `env` (e.g. an
/// empty one in tests, whatever the shell running them exports)
fn new_pki_locations_with(
    config_dir: &Path,
    data_dir: &Path,
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> Result<PkiLocations> {
    let config_path = config_dir.join("config.toml");
    // The services take these from their environment files over the
    // config: a new PKI placed by the config alone would land where they do
    // not look (and the key perhaps in the server's reach)
    // Each service's files, in the order it reads them: the environment
    // file, else (under OpenRC, for the main config) its own conf.d file
    let environment = config_dir.join("environment");
    let mut services = vec![vec![environment.clone()]];
    if config_dir == Path::new("/etc/corevpn") && Path::new("/run/openrc").is_dir() {
        services = ["corevpn-server", "corevpn-web"]
            .iter()
            .map(|name| vec![environment.clone(), Path::new("/etc/conf.d").join(name)])
            .collect();
    }
    for var in ["COREVPN_CA_KEY", "COREVPN_REVOCATION_LIST"] {
        // (as read below, a value that is not UTF-8 included; compared as
        // paths, so `a//b` and `a/b` agree)
        let own = env(var).filter(|v| !v.is_empty()).map(PathBuf::from);
        let theirs = services
            .iter()
            .map(|files| service_env_value(files, var))
            .collect::<Result<Vec<_>>>()?;
        // (the services must agree, or no one place serves them all)
        if theirs.windows(2).any(|pair| {
            pair[0].as_ref().map(|v| Path::new(&v.1)) != pair[1].as_ref().map(|v| Path::new(&v.1))
        }) {
            anyhow::bail!(
                "The services get different {var} values from their environment \
                 files ({}): make them the same first",
                theirs
                    .iter()
                    .flatten()
                    .map(|(file, value)| format!("{value} in {}", file.display()))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        let Some((file, theirs)) = theirs.into_iter().flatten().next() else {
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
                    "{var} is {} here but {theirs} in {} for the services: \
                     make them the same, so the new PKI goes where they look",
                    own.display(),
                    file.display()
                );
            }
            continue;
        }
        anyhow::bail!(
            "{} sets {var} for the services: set it for setup too (e.g. \
             `set -a; . {}; set +a` first), so the new PKI goes where they look",
            file.display(),
            file.display()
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
            ServerConfig::check_env_ca_key_for_new_pki(&config_path, data_dir, &key)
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
    // server's reach, whoever writes it: the server's user owns the
    // directory, so it can replace the key and the CA certificate there)
    if key_in_data_dir(&key_path, data_dir) {
        eprintln!(
            "Note: the CA key {} is in the data directory, within the VPN server's \
             reach whoever writes it: the server's user can replace it and the CA \
             certificate there with its own pair. (Written by root it stays root's, \
             mode 0600, so only a web UI run as root can issue from it.) Set \
             COREVPN_CA_KEY to a place only the issuing user can read instead (e.g. \
             /var/lib/corevpn-ca/ca.key, owned by the web UI's user, as the packages \
             do).",
            key_path.display()
        );
    }
    Ok(PkiLocations {
        ca_key,
        revocation_list,
    })
}

/// Run interactive CLI setup
pub async fn run_interactive_setup(data_dir: &Path) -> Result<()> {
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
    let mut config = ServerConfig::default_config(&public_host);
    config.server.data_dir = data_dir.to_path_buf();
    config.security.revocation_list = locations.revocation_list;
    config.security.ca_key = locations.ca_key;
    config.server.listen_addr =
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), port);
    config.server.protocol = protocol.to_string();
    config.server.data_dir = data_dir.to_path_buf();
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
                let user = server_user()?;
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
    println!("  1. Start the server:");
    println!("     {}", style("sudo corevpn-server run").cyan());
    println!();
    println!("  2. Generate a client config:");
    println!(
        "     {}",
        style("corevpn-server client -u user@example.com").cyan()
    );
    println!();
    println!("  3. Import the .ovpn file into your VPN client");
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
    fn a_leftover_backup_refuses_setup_before_anything_is_asked() {
        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().join("etc");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        // (setup's environment empty: never what the shell running the
        // tests exports, e.g. COREVPN_CA_KEY)
        let none = |_: &str| None;
        assert!(new_pki_locations_with(&config_dir, &data_dir, &none).is_ok());
        std::fs::write(data_dir.join("ta.key.corevpn-old"), "old").unwrap();
        assert!(new_pki_locations_with(&config_dir, &data_dir, &none).is_err());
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
    fn a_shell_command_acts_on_the_files_the_services_read() {
        let dir = tempfile::tempdir().unwrap();
        let env = dir.path().join("environment");
        std::fs::write(
            &env,
            "COREVPN_REVOCATION_LIST=/srv/shared/revoked.json\nCOREVPN_CA_KEY=/srv/ca/ca.key\n",
        )
        .unwrap();
        let files = [env.clone()];
        let mut own = ServerConfig::default_config("vpn.example.com");
        own.server.data_dir = PathBuf::from("/var/lib/corevpn");
        own.security.revocation_list = Some(PathBuf::from(
            "/var/lib/corevpn-revocation/revoked-clients.json",
        ));
        let none = |_: &str| None;
        // (none set in the shell: the services' places)
        let mut config = own.clone();
        follow_service_environment_with(&files, &mut config, &own, &none).unwrap();
        assert_eq!(
            config.revocation_list_path(),
            PathBuf::from("/srv/shared/revoked.json")
        );
        assert_eq!(config.ca_key_path(), PathBuf::from("/srv/ca/ca.key"));
        // (the same file in the shell, however spelled: as the services')
        let mut config = own.clone();
        follow_service_environment_with(&files, &mut config, &own, &|var| {
            (var == "COREVPN_REVOCATION_LIST").then(|| "/srv/shared//revoked.json".into())
        })
        .unwrap();
        assert_eq!(
            config.revocation_list_path(),
            PathBuf::from("/srv/shared/revoked.json")
        );
        // (another in the shell: refused)
        let mut config = own.clone();
        assert!(
            follow_service_environment_with(&files, &mut config, &own, &|var| {
                (var == "COREVPN_REVOCATION_LIST").then(|| "/elsewhere.json".into())
            })
            .is_err()
        );
        // (no environment file: the config's own, and a shell value naming
        // another file refused, the same one, relative, taken)
        let nothing = [dir.path().join("none")];
        let mut config = own.clone();
        follow_service_environment_with(&nothing, &mut config, &own, &none).unwrap();
        assert_eq!(
            config.revocation_list_path(),
            PathBuf::from("/var/lib/corevpn-revocation/revoked-clients.json")
        );
        let mut config = own.clone();
        assert!(
            follow_service_environment_with(&nothing, &mut config, &own, &|var| {
                (var == "COREVPN_REVOCATION_LIST").then(|| "/tmp/test.json".into())
            })
            .is_err()
        );
        let mut config = own.clone();
        follow_service_environment_with(&nothing, &mut config, &own, &|var| {
            (var == "COREVPN_CA_KEY").then(|| "x/../ca.key".into())
        })
        .unwrap();
        assert_eq!(
            config.ca_key_path(),
            PathBuf::from("/var/lib/corevpn/ca.key")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_shell_command_unable_to_read_the_services_file_takes_the_shells_value() {
        use std::os::unix::fs::PermissionsExt as _;
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let env = dir.path().join("environment");
        std::fs::write(&env, "COREVPN_REVOCATION_LIST=/srv/shared/revoked.json\n").unwrap();
        std::fs::set_permissions(&env, std::fs::Permissions::from_mode(0o000)).unwrap();
        let own = ServerConfig::default_config("vpn.example.com");
        let mut config = own.clone();
        let err =
            follow_service_environment_with(std::slice::from_ref(&env), &mut config, &own, &|_| {
                None
            })
            .unwrap_err();
        assert!(format!("{err:#}").contains("run this as root"), "{err:#}");
        let mut config = own.clone();
        follow_service_environment_with(&[env], &mut config, &own, &|var| {
            Some(
                if var == "COREVPN_CA_KEY" {
                    "/srv/ca/ca.key"
                } else {
                    "/srv/shared/revoked.json"
                }
                .into(),
            )
        })
        .unwrap();
        assert_eq!(
            config.revocation_list_path(),
            PathBuf::from("/srv/shared/revoked.json")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_shell_command_on_a_linked_config_reads_the_file_beside_the_link() {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("etc");
        let cm = dir.path().join("cm");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::create_dir_all(&cm).unwrap();
        let mut own = ServerConfig::default_config("vpn.example.com");
        own.server.data_dir = dir.path().join("data");
        std::fs::write(cm.join("config.toml"), own.to_toml().unwrap()).unwrap();
        std::os::unix::fs::symlink(cm.join("config.toml"), etc.join("config.toml")).unwrap();
        std::fs::write(
            etc.join("environment"),
            "COREVPN_REVOCATION_LIST=/srv/shared/revoked.json\n",
        )
        .unwrap();
        let mut config = own.clone();
        follow_service_environment(&etc.join("config.toml"), &mut config).unwrap();
        assert_eq!(
            config.revocation_list_path(),
            PathBuf::from("/srv/shared/revoked.json")
        );
    }

    #[test]
    fn a_service_gets_the_first_value_its_files_set() {
        let dir = tempfile::tempdir().unwrap();
        let env = dir.path().join("environment");
        let confd = dir.path().join("corevpn-web");
        // (an empty value sets nothing: the next file's counts)
        std::fs::write(&env, "COREVPN_CA_KEY=\n").unwrap();
        std::fs::write(&confd, "COREVPN_CA_KEY=/b/ca.key\n").unwrap();
        let files = [env.clone(), confd.clone()];
        let got = service_env_value(&files, "COREVPN_CA_KEY").unwrap();
        assert_eq!(got, Some((confd, "/b/ca.key".to_string())));
        std::fs::write(&env, "COREVPN_CA_KEY=/a/ca.key\n").unwrap();
        let got = service_env_value(&files, "COREVPN_CA_KEY").unwrap();
        assert_eq!(got, Some((env, "/a/ca.key".to_string())));
        assert_eq!(
            service_env_value(&files, "COREVPN_REVOCATION_LIST").unwrap(),
            None
        );
    }
}

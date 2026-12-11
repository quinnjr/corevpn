//! CoreVPN Server
//!
//! A secure, OpenVPN-compatible VPN server with OAuth2 support.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tracing::{error, info, warn};

pub mod audit;
mod connection_log;
mod server;
mod setup;
mod webui;

use corevpn_config::ServerConfig;

#[derive(Parser)]
#[command(name = "corevpn-server")]
#[command(about = "CoreVPN - Secure OpenVPN-compatible server with OAuth2")]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize and configure a new VPN server (interactive wizard)
    Setup {
        /// Data directory
        #[arg(short, long, default_value = "/var/lib/corevpn")]
        data_dir: PathBuf,

        /// Run web-based setup instead of CLI
        #[arg(long)]
        web: bool,

        /// Make the PKI for a Kubernetes Secret (as the Helm notes and
        /// deploy/kubernetes run setup): the next steps say how to load it
        /// there, never how to start services here
        #[arg(long, conflicts_with = "web")]
        kubernetes: bool,
    },

    /// Start the VPN server
    Run {
        /// Configuration file path
        #[arg(short, long, default_value = "/etc/corevpn/config.toml")]
        config: PathBuf,

        /// Ghost mode: disable ALL connection logging (overrides config)
        /// No connection data will be stored, tracked, or persisted.
        /// Useful for privacy-focused deployments.
        #[arg(long)]
        ghost: bool,
    },

    /// Generate a client configuration
    Client {
        /// Configuration file path
        #[arg(short, long, default_value = "/etc/corevpn/config.toml")]
        config: PathBuf,

        /// Client name: the certificate's Common Name, which `revoke --user`
        /// names
        #[arg(short, long)]
        user: String,

        /// Email to put in the certificate (none by default)
        #[arg(long)]
        email: Option<String>,

        /// Output file (default: `<user>.ovpn`)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },

    /// Revoke a client: refuse every certificate issued to it so far
    ///
    /// Running servers re-read the list every few seconds, refuse those
    /// certificates and drop the client's connected sessions; no restart
    /// is needed. Generating a new config for the same user afterwards
    /// issues a valid certificate.
    Revoke {
        /// Configuration file path
        #[arg(short, long, default_value = "/etc/corevpn/config.toml")]
        config: PathBuf,

        /// Client name (certificate Common Name)
        #[arg(short, long)]
        user: String,
    },

    /// Show server status
    Status {
        /// Configuration file path
        #[arg(short, long, default_value = "/etc/corevpn/config.toml")]
        config: PathBuf,
    },

    /// Remove a stale revocation-list lock file (for the upgrade helper):
    /// only an empty regular file with one name, never followed through a
    /// link, taken without waiting. Exits 0 when removed or not there, 3 when
    /// another process holds it, 4 when another file took its name
    /// meanwhile, 2 when it is no such file
    #[command(hide = true)]
    ClearStaleLock {
        /// The lock file
        path: PathBuf,
    },

    /// Diagnose and fix common issues
    Doctor {
        /// Configuration file path
        #[arg(short, long, default_value = "/etc/corevpn/config.toml")]
        config: PathBuf,
    },

    /// Start the admin web interface
    ///
    /// Requires COREVPN_ADMIN_PASSWORD environment variable to be set.
    /// Username is always "admin".
    Web {
        /// Configuration file path
        #[arg(short, long, default_value = "/etc/corevpn/config.toml")]
        config: PathBuf,

        /// Web UI listen address
        #[arg(short, long, default_value = "127.0.0.1:8080")]
        listen: SocketAddr,

        /// When the session cookie is Secure: auto (when a TLS proxy in
        /// front says the request came over HTTPS), always, or never (e.g.
        /// behind a proxy that passes on a client's own X-Forwarded-Proto).
        /// auto reads the header's first value, the outermost proxy's: it
        /// must set it itself (nginx: `proxy_set_header X-Forwarded-Proto
        /// $scheme;`), never append to one the client sent
        /// (Forwarded's proto is read only where no X-Forwarded-Proto is sent).
        /// Default: COREVPN_WEB_SECURE_COOKIE, else auto
        #[arg(long, value_enum, ignore_case = true)]
        secure_cookie: Option<webui::csrf::SecureCookie>,

        /// A proxy (address or CIDR) trusted to name a request's client in
        /// X-Forwarded-For, for sign-in pacing, which counts each client's
        /// failures on its own (e.g. the ingress controller's own pods;
        /// never a whole network others share: any address trusted can
        /// name any client). It must add the client to X-Forwarded-For
        /// itself (nginx: `$proxy_add_x_forwarded_for`), never only pass
        /// on the client's own; a Forwarded header is not read.
        /// Repeat or separate with commas. Default:
        /// COREVPN_WEB_TRUSTED_PROXIES, else none (each connection's own
        /// address)
        #[arg(long = "trusted-proxy", value_delimiter = ',')]
        trusted_proxies: Vec<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    // Process-default rustls provider, used only by outbound HTTPS (e.g. to
    // OAuth identity providers): aws-lc-rs defaults, which prefer
    // X25519MLKEM768 but fall back to classical groups for providers that
    // lack it. Every TLS endpoint CoreVPN serves uses the post-quantum-only
    // corevpn_protocol::pq_crypto_provider() instead.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("Failed to install rustls crypto provider");

    let cli = Cli::parse();

    match cli.command {
        Commands::Setup {
            data_dir,
            web,
            kubernetes,
        } => {
            if web {
                setup::run_web_setup(&data_dir).await?;
            } else {
                setup::run_interactive_setup(&data_dir, kubernetes).await?;
            }
        }
        Commands::Run { config, ghost } => {
            let mut server_config = ServerConfig::load(&config)
                .with_context(|| format!("Failed to load config from {:?}", config))?;

            // Ghost mode: override config to disable all logging
            if ghost {
                server_config.logging.connection_mode = corevpn_config::ConnectionLogMode::None;
            }

            setup_logging(&server_config);
            // Once logging is set up, so the confirmation is seen
            if ghost {
                warn!("🔒 Ghost mode enabled - NO connection logging");
            }
            info!("Starting CoreVPN server...");

            server::run_server(server_config).await?;
        }
        Commands::Client {
            config,
            user,
            email,
            output,
        } => {
            let email = cli_email(email)?;
            let mut server_config = ServerConfig::load(&config)
                .with_context(|| format!("Failed to load config from {:?}", config))?;
            setup::check_data_dir_is_clear(&server_config)?;
            // (the CA key the services use, from their environment files)
            setup::follow_service_environment(
                &config,
                &mut server_config,
                &["COREVPN_CA_KEY", "COREVPN_REVOCATION_LIST"],
            )?;

            setup_cli_logging();
            generate_client_config(&server_config, &user, email.as_deref(), output.as_deref())?;
        }
        Commands::Revoke { config, user } => {
            let mut server_config = ServerConfig::load(&config)
                .with_context(|| format!("Failed to load config from {:?}", config))?;
            // (the list the servers read, from their environment files;
            // never the CA key, which revoking does not use)
            setup::follow_service_environment(
                &config,
                &mut server_config,
                &["COREVPN_REVOCATION_LIST"],
            )?;
            // (a relative data directory minded only where the list is in it)
            setup::check_revocation_list_is_clear(&server_config)?;
            if !corevpn_config::revocation::is_valid_client_name(&user) {
                anyhow::bail!(
                    "Invalid client name {:?}: it must be the exact certificate name \
                     (1-64 characters, no surrounding spaces or control characters)",
                    user
                );
            }
            setup_cli_logging();
            let path = server_config.revocation_list_path();
            corevpn_config::RevocationList::update(&path, |list| list.revoke(&user))
                .map_err(|e| revoke_failure(e, &path, &user))?;
            println!(
                "Revoked all certificates issued to {:?} (list: {:?}). Running servers \
                 refuse them and disconnect connected sessions within a few seconds.",
                user, path
            );
        }
        Commands::Status { config } => {
            let server_config = ServerConfig::load(&config)
                .with_context(|| format!("Failed to load config from {:?}", config))?;

            show_status(&server_config).await?;
        }
        Commands::ClearStaleLock { path } => {
            std::process::exit(clear_stale_lock_status(&path));
        }
        Commands::Doctor { config } => {
            let mut config_result = ServerConfig::load(&config);
            // (the CA key the services use, from their environment files,
            // as `client` takes it: never `data_dir/ca.key` said missing,
            // and setup advised, beside a key kept elsewhere)
            // (only where its data directory is clear: a relative one,
            // away from `/`, is refused by doctor itself, never followed
            // from here)
            let mut environment_problem = None;
            if let Ok(server_config) = &mut config_result {
                if setup::check_data_dir_is_clear(server_config).is_ok() {
                    // (its warning said with doctor's own findings, never
                    // above them)
                    // (an issue where `client` would refuse, e.g. a value
                    // read otherwise than the services read it; a note
                    // where only this user cannot read a file)
                    let mut warning: Option<(String, bool)> = None;
                    let followed = setup::follow_service_environment_warning(
                        &config,
                        server_config,
                        &["COREVPN_CA_KEY"],
                        &mut |problem, access| warning = Some((problem.to_string(), access)),
                    );
                    environment_problem = match (warning, followed) {
                        (Some((warning, access)), Err(e)) => {
                            Some((format!("{warning} ({e:#})"), !access))
                        }
                        (None, Err(e)) => Some((format!("{e:#}"), true)),
                        (Some((warning, _)), Ok(())) => Some((warning, false)),
                        (None, Ok(())) => None,
                    };
                }
            }
            let web_here = setup::web_ui_runs(&config);
            let issues = run_doctor(&config, config_result, environment_problem, web_here).await?;
            // (a failing exit, for scripts and monitoring that run it; notes,
            // e.g. what this user cannot read, never fail it)
            if !issues.is_empty() {
                std::process::exit(1);
            }
        }
        Commands::Web {
            config,
            listen,
            secure_cookie,
            trusted_proxies,
        } => {
            webui::csrf::set_secure_cookie(secure_cookie_mode(
                secure_cookie,
                std::env::var("COREVPN_WEB_SECURE_COOKIE"),
            )?);
            webui::auth::set_trusted_proxies(trusted_proxy_list(
                &trusted_proxies,
                std::env::var("COREVPN_WEB_TRUSTED_PROXIES"),
            )?);
            let server_config = ServerConfig::load(&config)
                .with_context(|| format!("Failed to load config from {:?}", config))?;

            setup_logging(&server_config);
            run_web_ui(server_config, listen).await?;
        }
    }

    Ok(())
}

/// What to say of a CA key missing at `key`: setup advised only where
/// there is no CA certificate at `cert` either; beside one, the key is to
/// be restored (a new CA would leave every client config issued unable to
/// verify)
fn missing_ca_key(key: &std::path::Path, cert: &std::path::Path) -> String {
    // (one this user cannot look at may well be there: setup advised only
    // where it is surely missing)
    if !std::fs::symlink_metadata(cert).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        format!(
            "No CA key at {}, beside the CA certificate {}: client configs cannot be \
             issued until it is there (check what is mounted there and security.ca_key / \
             COREVPN_CA_KEY, or restore it from a backup; setup would make a new CA, \
             which no client issued before verifies)",
            key.display(),
            cert.display()
        )
    } else {
        format!(
            "No CA key at {}: client configs cannot be issued until there is one (run \
             setup, or check security.ca_key / COREVPN_CA_KEY)",
            key.display()
        )
    }
}

/// Why client configs cannot be issued from the CA certificate at `path`,
/// if it is there and cannot be: e.g. an intermediate CA's, which this
/// version no longer issues from
fn ca_certificate_problem(path: &std::path::Path, key: &std::path::Path) -> Option<String> {
    // (none: said where the CA key is there, as every issue fails on it,
    // else left to the CA key's check, which says none is there; one this
    // user cannot read, or no regular text file, said, as every issue fails
    // on it too)
    let text = match corevpn_config::generator::read_regular_file(path, 1 << 20) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // (none: the CA key's check says so; one it cannot look at,
            // e.g. in a directory this user cannot search, may well be
            // there, so the missing certificate is said too)
            let seen = match std::fs::symlink_metadata(key) {
                Ok(_) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
                Err(_) => false,
            };
            // (a key this user cannot look at never said to be there)
            if !seen {
                return Some(format!(
                    "No CA certificate at {}; whether the CA key {} is there could not be \
                     told as this user: if it is, client configs cannot be issued until the \
                     certificate is restored (check as root, or what is mounted there)",
                    path.display(),
                    key.display()
                ));
            }
            return Some(format!(
                "No CA certificate at {}, beside the CA key {}: client configs cannot be \
                 issued until it is there (check what is mounted there, or restore it \
                 from a backup)",
                path.display(),
                key.display()
            ));
        }
        Err(e) => {
            return Some(format!(
                "Cannot read the CA certificate {}: {e}. Client configs cannot be issued \
                 until it is a regular text file this user can read (check \
                 server.data_dir and what is mounted there)",
                path.display()
            ));
        }
    };
    let e = corevpn_crypto::cert::check_ca_certificate(&text).err()?;
    Some(ca_certificate_advice(path, &e))
}

/// What a CA certificate `check_ca_certificate` refused with `e` means
/// for issuing, with what to do about it
fn ca_certificate_advice(path: &std::path::Path, e: &corevpn_crypto::CryptoError) -> String {
    // (one not valid yet, its last check, is otherwise fine: most likely
    // this host's clock is behind, never a reason for a new CA)
    if corevpn_crypto::cert::is_not_yet_valid(e) {
        return format!(
            "Cannot issue client configs from the CA certificate {}: {e}. Check this \
             host's clock (it may be behind the one that made the CA); every request to \
             issue one fails until the certificate's start has passed",
            path.display()
        );
    }
    format!(
        "Cannot issue client configs from the CA certificate {}: {e}. Every request to \
         issue one fails until it is a current, self-signed root CA's: run setup to make \
         a new CA (client configs issued before must then be reissued)",
        path.display()
    )
}

/// Warnings for one-off commands (e.g. a revocation whose directory could
/// not be synced), on stderr: stdout may carry a generated config
fn setup_cli_logging() {
    use tracing_subscriber::{EnvFilter, fmt};
    fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();
}

fn setup_logging(config: &ServerConfig) {
    use tracing_subscriber::{EnvFilter, fmt, prelude::*};

    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&config.logging.level));

    let subscriber = tracing_subscriber::registry().with(filter);

    if config.logging.format == "json" {
        subscriber.with(fmt::layer().json()).init();
    } else {
        subscriber.with(fmt::layer().pretty()).init();
    }
}

/// The CA certificate at `ca_path`, to salt the web UI's form key with (see
/// `webui::csrf::deployment_of`): not read with `secret_set`
/// (COREVPN_WEB_CSRF_KEY makes the key, no salt used); unreadable, none,
/// saying that this replica's forms then match only replicas that could
/// not read it either
fn ca_cert_for_salt(ca_path: &std::path::Path, secret_set: bool) -> Option<String> {
    if secret_set {
        return None;
    }
    match corevpn_config::generator::read_regular_file(ca_path, 1 << 20) {
        Ok(ca_cert) => Some(ca_cert),
        Err(e) => {
            warn!(
                "Cannot read the CA certificate {} ({e}): the web UI's form key is salted \
                 without it until it restarts with one, so other replicas, which read it, \
                 refuse this one's forms (set {} to a random secret, the same on every \
                 replica, to need no CA here)",
                ca_path.display(),
                webui::csrf::TOKEN_SECRET_ENV
            );
            None
        }
    }
}

/// `client --email`, checked as the web UI's New Client form checks one
/// (empty: none)
fn cli_email(email: Option<String>) -> Result<Option<String>> {
    match email.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(email) if webui::routes::valid_email(email) => Ok(Some(email.to_string())),
        Some(email) => anyhow::bail!(
            "Invalid --email {email:?}: an address such as alice@example.com, ASCII \
             only, at most 64 characters before the @ and 254 in all"
        ),
    }
}

fn generate_client_config(
    config: &ServerConfig,
    username: &str,
    email: Option<&str>,
    output: Option<&std::path::Path>,
) -> Result<()> {
    use corevpn_config::generator::ConfigGenerator;
    use corevpn_crypto::CertificateAuthority;

    // Status goes to stderr: the config itself may go to stdout
    // (`--output /dev/stdout`)
    eprintln!("Generating client configuration for: {}", username);

    let output_path = output.map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(corevpn_config::generator::client_config_filename(username))
    });
    // Different names can share a default file name (e.g. "a.b" and "a_b"):
    // never silently replace another client's config. Checked before a
    // certificate is issued, so none is issued only to be discarded.
    if output.is_none() && std::fs::symlink_metadata(&output_path).is_ok() {
        anyhow::bail!(
            "{:?} already exists (possibly another client's config); remove it or pass --output",
            output_path
        );
    }

    // Load CA
    let ca_cert = corevpn_config::generator::read_regular_file(&config.ca_cert_path(), 1 << 20)
        .context("Failed to read CA certificate")?;
    let ca_key = corevpn_config::generator::read_secret_file(&config.ca_key_path(), 1 << 20)
        .context("Failed to read CA key")?;

    let ca = CertificateAuthority::from_pem(&ca_cert, &ca_key).context("Failed to load CA")?;

    // Load tls-auth key if exists
    let ta_key = config
        .client_ta_key()
        .context("Failed to read tls-auth key")?;

    // Generate config
    let generator = ConfigGenerator::new(config.clone(), ca, ta_key);
    let generated = generator
        .generate_client_config(username, email)
        .context("Failed to generate client config")?;

    // Write output
    // Owner-only: the file holds the client's private key. A default name
    // is never written over, even if created since the check above.
    let content = generated.ovpn_content.as_bytes();
    if output.is_none() {
        corevpn_config::generator::write_new_private_file(&output_path, content)
    } else {
        corevpn_config::generator::write_private_file(&output_path, content)
    }
    .with_context(|| format!("Failed to write config file {:?}", output_path))?;

    eprintln!("Client configuration saved to: {:?}", output_path);
    eprintln!("\nTo connect:");
    eprintln!("  1. Copy this file to your device");
    eprintln!("  2. Import into your OpenVPN client");
    eprintln!("  3. Connect!");

    Ok(())
}

async fn show_status(config: &ServerConfig) -> Result<()> {
    println!("CoreVPN Server Status");
    println!("=====================");
    println!();
    println!("Configuration:");
    println!("  Public Host: {}", config.server.public_host);
    println!("  Listen Address: {}", config.server.listen_addr);
    println!("  Protocol: {}", config.server.protocol);
    println!("  Max Clients: {}", config.server.max_clients);
    println!();
    println!("Network:");
    println!("  Subnet: {}", config.network.subnet);
    println!("  DNS: {:?}", config.network.dns);
    println!("  Full Tunnel: {}", config.network.redirect_gateway);
    println!();
    println!("Security:");
    println!("  Cipher: {}", config.security.cipher);
    println!("  TLS Version: {}", config.security.tls_min_version);
    println!("  TLS Auth: {}", config.security.tls_auth);
    println!("  PFS: {}", config.security.pfs);
    println!();

    if let Some(oauth) = &config.oauth {
        println!("OAuth2:");
        println!("  Enabled: {}", oauth.enabled);
        println!("  Provider: {}", oauth.provider);
        if !oauth.allowed_domains.is_empty() {
            println!("  Allowed Domains: {:?}", oauth.allowed_domains);
        }
    }

    // Check if server is running (simplified check)
    println!();
    println!("Status: Configuration OK");

    Ok(())
}

async fn run_web_ui(config: ServerConfig, listen: SocketAddr) -> Result<()> {
    use corevpn_core::SessionManager;

    info!("Starting CoreVPN Web UI...");

    // Check if admin password is configured
    if let Some(problem) = webui::auth_problem() {
        error!(
            "Admin password {problem}: set {} to a random password, e.g. from \
             `openssl rand -base64 32` run in a shell.",
            webui::ADMIN_PASSWORD_ENV
        );
        anyhow::bail!(
            "Admin password {problem}: set {} to a random password, e.g. from \
             `openssl rand -base64 32` run in a shell.",
            webui::ADMIN_PASSWORD_ENV
        );
    }
    // (the CSRF token key: from COREVPN_WEB_CSRF_KEY where set, else from
    // the password now known good, salted by the deployment every
    // replica's config names alike, its host and web_ui_salt, and its CA
    // certificate: see csrf::TOKEN_KEY and csrf::deployment_of)
    if let Some(problem) = webui::csrf::token_secret_problem() {
        error!("{problem}");
        anyhow::bail!("{problem}");
    }
    if !webui::csrf::token_secret_set() {
        tracing::warn!(
            "{} is not set: the web UI's form key comes from the admin password, so a \
             captured page and its cookie (e.g. in a proxy's log) can test guesses at it. \
             Set it to a random secret, e.g. from `openssl rand -base64 32`, the same on \
             every web UI replica",
            webui::csrf::TOKEN_SECRET_ENV
        );
    }
    // (Argon2id's moment of work, and the CA certificate's read, off the
    // async runtime: a regular file only, of at most 1 MiB, as issuing
    // reads it, never a FIFO or a device that could hang the start)
    let salted = config.clone();
    let secret_set = webui::csrf::token_secret_set();
    tokio::task::spawn_blocking(move || {
        let ca_cert = ca_cert_for_salt(&salted.ca_cert_path(), secret_set);
        let deployment = webui::csrf::deployment_of(&salted, ca_cert.as_deref().map(str::as_bytes));
        webui::csrf::prepare_token_key(&deployment);
    })
    .await
    .context("Deriving the CSRF token key")?;

    // Issuing needs the CA key: say at once if this user cannot read it
    // (e.g. a key an upgrade could not move to where the web UI's user
    // owns it), rather than only on each request
    // (only opened: reading the key here would leave a copy of it in freed
    // memory)
    let ca_key = config.ca_key_path();
    if let Err(e) = corevpn_config::generator::open_regular_file(&ca_key) {
        if e.kind() == std::io::ErrorKind::NotFound {
            warn!("{}", missing_ca_key(&ca_key, &config.ca_cert_path()));
        } else if e.kind() == std::io::ErrorKind::PermissionDenied {
            error!(
                "Cannot read the CA key {}: {e}. Client configs cannot be issued until this \
                 user can (packages: see the warnings of isolate-ca-key, in /usr/lib/corevpn \
                 or <prefix>/lib/corevpn, and run it again)",
                ca_key.display()
            );
        } else {
            // (e.g. a directory or a FIFO there, a mis-mounted volume, or
            // an I/O error: nothing the packaging helper fixes)
            error!(
                "Cannot use the CA key {}: {e}. Client configs cannot be issued until it \
                 is a regular file this user can read (check security.ca_key / \
                 COREVPN_CA_KEY and what is mounted there)",
                ca_key.display()
            );
        }
    }

    // (and the CA certificate, public, read: one it cannot issue from, e.g.
    // an intermediate CA's an older version issued from, said at once,
    // never only as a failure of each request)
    if let Some(problem) = ca_certificate_problem(&config.ca_cert_path(), &ca_key) {
        error!("{problem}");
    }

    // (once here, not on every config issued; not recorded as seen, so a
    // ta.key setup writes after this, e.g. in a Compose quick start, is
    // issued without a warning)
    if config.security.tls_auth {
        match config.client_ta_key_now() {
            Ok(Some(_)) => {}
            Ok(None) => warn!(
                "tls-auth is on, but {} is missing or empty: client configs are issued \
                 without tls-auth, as the server runs",
                config.ta_key_path().display()
            ),
            // (not a usable key, whether the file's kind, size or text:
            // the server refuses it too)
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => error!(
                "{e}: not a usable tls-auth key. The VPN server refuses to start on it and \
                 no client config can be issued: it must be a regular UTF-8 text file of at \
                 most 64 KiB holding one OpenVPN static key (in its BEGIN and END lines, \
                 or its 512 hex digits alone); if \
                 it is mounted, check the mount before regenerating it with setup"
            ),
            // (the server makes its own ta.key readable by the group as it
            // starts, maybe just after this: issuing is checked again then)
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => warn!(
                "Cannot read {} yet: {e}. The VPN server shares it with the corevpn group \
                 as it starts; until this user can read it, client configs cannot be issued",
                config.ta_key_path().display()
            ),
            Err(e) => error!(
                "Cannot read {}: {e}. No client config can be issued until it can be read",
                config.ta_key_path().display()
            ),
        }
    }

    info!("Dashboard: http://{}", listen);
    info!("Username: {}", webui::ADMIN_USERNAME);
    info!("Password: (from {} env var)", webui::ADMIN_PASSWORD_ENV);

    // Create session manager for the web UI
    let session_manager = SessionManager::new(
        config.server.max_clients as usize,
        chrono::Duration::hours(24),
    );

    // Create web UI state
    let state = webui::WebUiState::new(config, session_manager);

    // Create router
    let app = webui::create_router(state);

    // Start server
    let listener = tokio::net::TcpListener::bind(listen).await?;
    info!("Web UI listening on {}", listen);

    // (each connection's address, which sign-in pacing counts by)
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;

    Ok(())
}

/// Check the setup and print what is wrong, returning those issues (what
/// could not be checked here, e.g. as this user, is printed as notes, never
/// returned: doctor fails on issues alone, among them a tls-auth key the
/// config asks for that the server runs without, being empty or missing)
async fn run_doctor(
    _config_path: &std::path::Path,
    config_result: Result<ServerConfig, corevpn_config::ConfigError>,
    environment_problem: Option<(String, bool)>,
    web_here: bool,
) -> Result<Vec<String>> {
    use console::{Emoji, style};

    static CHECK: Emoji<'_, '_> = Emoji("✅ ", "[OK] ");
    static CROSS: Emoji<'_, '_> = Emoji("❌ ", "[FAIL] ");
    static WARN: Emoji<'_, '_> = Emoji("⚠️  ", "[WARN] ");

    println!("CoreVPN Doctor");
    println!("==============");
    println!();

    let mut issues = Vec::new();
    // (what could not be checked, e.g. as this user, or a port the running
    // server holds: said, never a failure)
    let mut notes = Vec::new();
    // (where the services' environment files could not be followed: said,
    // the config's own places checked)
    // (the CA key's place then unconfirmed: one missing there is a note)
    let key_place_unsure = environment_problem.is_some();
    if let Some((problem, issue)) = environment_problem {
        if issue {
            println!("{} {problem}", CROSS);
            issues.push(problem);
        } else {
            println!("{} {problem}", WARN);
            notes.push(problem);
        }
    }

    // Check config file
    print!("Checking configuration file... ");
    match &config_result {
        Ok(_) => println!("{} Configuration valid", CHECK),
        Err(e) => {
            println!("{} {}", CROSS, e);
            issues.push(format!("Fix configuration: {}", e));
        }
    }

    // Check data directory
    // (a relative one names a place from `/` alone, where the services
    // run: checked from anywhere else, it would be another directory's
    // files said missing, and setup advised over the services' PKI)
    let data_dir_clear = match &config_result {
        Ok(config) => match setup::check_data_dir_is_clear(config) {
            Ok(()) => true,
            Err(e) => {
                println!("Checking data directory... {} {e:#}", CROSS);
                issues.push(format!("{e:#}"));
                false
            }
        },
        Err(_) => false,
    };
    if let (Ok(config), true) = (&config_result, data_dir_clear) {
        let data_dir = config.data_dir();

        // (whether `path` is there: one this user cannot look at is a
        // note, never said missing and doctor failed for it)
        let there = |path: &std::path::Path, notes: &mut Vec<String>| match std::fs::metadata(path)
        {
            Ok(_) => Some(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
            Err(e) => {
                println!("{} Cannot look at it as this user ({e})", WARN);
                notes.push(format!(
                    "{} cannot be looked at as this user ({e}): run doctor as root (or the \
                     services' user) to check it",
                    path.display()
                ));
                None
            }
        };

        print!("Checking data directory... ");
        // (a link to nothing, e.g. to a volume not mounted: its mount to
        // restore, never a new directory, nor setup over its PKI)
        let data_dir_dangling = std::fs::metadata(data_dir)
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            && std::fs::symlink_metadata(data_dir).is_ok();
        match there(data_dir, &mut notes) {
            Some(true) => println!("{} {:?} exists", CHECK, data_dir),
            Some(false) if data_dir_dangling => {
                let problem = format!(
                    "{} is a link to nothing: check what is mounted there, or restore it",
                    data_dir.display()
                );
                println!("{} {}", CROSS, problem);
                issues.push(problem);
            }
            Some(false) => {
                println!("{} {:?} not found", CROSS, data_dir);
                issues.push(format!("Create data directory: mkdir -p {:?}", data_dir));
            }
            None => {}
        }

        // Check certificates
        // (one to issue from: only then is the CA key checked against it, never
        // blamed for the certificate's own problem)
        let mut ca_cert_usable = false;
        print!("Checking CA certificate... ");
        // (checked as the web UI checks it at start: one it cannot issue
        // from, e.g. an intermediate CA's, is an issue, not "found")
        // (opened without blocking, never a FIFO the server's user put
        // there, which would hang doctor)
        let opened = corevpn_config::generator::open_regular_file(&config.ca_cert_path()).err();
        if let Some(e) = opened
            .as_ref()
            .filter(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
        {
            // (this user's own lack of access says nothing of the web
            // UI's, which reads it as its own user)
            println!("{} Cannot read it as this user ({e})", WARN);
            notes.push(format!(
                "CA certificate not readable by this user ({e}): run doctor as root (or \
                 the web UI's user) to check it"
            ));
        } else if !opened
            .as_ref()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        {
            // (there, or opened otherwise than as missing, e.g. a link
            // loop: its own error said, never "not found" and setup advised
            // over it)
            match ca_certificate_problem(&config.ca_cert_path(), &config.ca_key_path()) {
                None => {
                    println!("{} Found", CHECK);
                    ca_cert_usable = true;
                }
                Some(problem) => {
                    println!("{} {}", CROSS, problem);
                    issues.push(problem);
                }
            }
        } else if let Some(problem) =
            ca_certificate_problem(&config.ca_cert_path(), &config.ca_key_path())
        {
            // (none beside a CA key: one to restore, never a new CA made by
            // setup, which every client config issued would stop verifying
            // against)
            println!("{} {}", CROSS, problem);
            issues.push(problem);
        } else if std::fs::symlink_metadata(config.ca_cert_path()).is_ok() {
            // (a link to nothing, e.g. into a volume not mounted)
            let problem = format!(
                "{} is a link to nothing: check what is mounted there, or restore it \
                 from a backup",
                config.ca_cert_path().display()
            );
            println!("{} {}", CROSS, problem);
            issues.push(problem);
        } else if data_dir_dangling || key_place_unsure {
            // (its data directory not there to look in, or its key's place
            // unclear: one to restore, never setup advised over a CA that
            // may well be there)
            let problem = format!(
                "No CA certificate at {}: restore it (or the mount of its directory); \
                 setup only where this is a new install, as it makes a new CA",
                config.ca_cert_path().display()
            );
            println!("{} {}", CROSS, problem);
            issues.push(problem);
        } else {
            println!("{} Not found", CROSS);
            issues.push("Run 'corevpn-server setup' to initialize PKI".to_string());
        }

        // (the CA key, where the services take it: issuing needs it)
        print!("Checking CA key... ");
        match corevpn_config::generator::open_regular_file(&config.ca_key_path()) {
            // (as issuing loads it: one that is not the certificate's, e.g.
            // restored from another backup, is an issue; checked only beside
            // a certificate to issue from, whose own problems are said above;
            // the key read and parsed as `client` reads it to issue)
            Ok(_) if !ca_cert_usable && key_place_unsure => println!(
                "{} Found at {}, which may not be where the services take it (see above)",
                WARN,
                config.ca_key_path().display()
            ),
            Ok(_) if !ca_cert_usable => println!("{} Found", CHECK),
            Ok(_) => {
                // (one that opens but cannot be read as issuing reads it,
                // e.g. not text or too large, an issue, never "found")
                let key =
                    corevpn_config::generator::read_secret_file(&config.ca_key_path(), 1 << 20)
                        .map_err(|e| {
                            let problem = format!(
                                "Cannot read the CA key {}: {e}. Client configs cannot be issued \
                             until it is a PEM private key",
                                config.ca_key_path().display()
                            );
                            println!("{} {}", CROSS, problem);
                            issues.push(problem);
                        })
                        .ok();
                let key_read = key.is_some();
                match corevpn_config::generator::read_regular_file(&config.ca_cert_path(), 1 << 20)
                    .ok()
                    .zip(key)
                {
                    Some((cert, key)) => {
                        match corevpn_crypto::CertificateAuthority::from_pem(&cert, &key) {
                            // (its place unconfirmed: said, the pair still checked)
                            Ok(_) if key_place_unsure => println!(
                                "{} Found at {}, the CA certificate's, which may not be where \
                                 the services take it (see above)",
                                WARN,
                                config.ca_key_path().display()
                            ),
                            Ok(_) => println!("{} Found, and the CA certificate's", CHECK),
                            Err(e) => {
                                let problem = format!(
                                    "The CA key {} cannot issue with the CA certificate: {e}",
                                    config.ca_key_path().display()
                                );
                                println!("{} {}", CROSS, problem);
                                issues.push(problem);
                            }
                        }
                    }
                    // (the key unreadable: said above)
                    None if !key_read => {}
                    // (the certificate unreadable: said by its own check)
                    None => println!("{} Found", CHECK),
                }
            }
            // (the web UI's alone, which a server's container or pod never
            // holds, and may be kept elsewhere: a note, never a failure;
            // a missing CA certificate, which the server needs, is the
            // issue)
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let problem = if key_place_unsure {
                    format!(
                        "No CA key at {}, but where the services take it could not be told \
                         (see above): check COREVPN_CA_KEY there",
                        config.ca_key_path().display()
                    )
                } else {
                    format!(
                        "{} (where the web UI runs, e.g. its own container, check it there)",
                        missing_ca_key(&config.ca_key_path(), &config.ca_cert_path())
                    )
                };
                // (where a web UI here runs this config, and the key's place
                // is known, issuing is broken: an issue)
                if web_here && !key_place_unsure {
                    println!("{} {}", CROSS, problem);
                    issues.push(problem);
                } else {
                    println!("{} {}", WARN, problem);
                    notes.push(problem);
                }
            }
            // (the web UI's alone to read: a note for any other user)
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                println!("{} Cannot read it as this user ({e})", WARN);
                notes.push(format!(
                    "CA key not readable by this user ({e}): run doctor as root (or the web \
                     UI's user) to check it"
                ));
            }
            Err(e) => {
                let problem = format!(
                    "Cannot open the CA key {}: {e}. Client configs cannot be issued until \
                     it is a regular file",
                    config.ca_key_path().display()
                );
                println!("{} {}", CROSS, problem);
                issues.push(problem);
            }
        }

        print!("Checking server certificate... ");
        match there(&config.server_cert_path(), &mut notes) {
            Some(true) => println!("{} Found", CHECK),
            Some(false) => {
                println!("{} Not found", CROSS);
                issues.push("Server certificate missing".to_string());
            }
            None => {}
        }

        print!("Checking TLS auth key... ");
        // (read as the server and web UI read it: one they refuse is an
        // issue, not "found")
        if !config.security.tls_auth {
            println!("{} Not required", CHECK);
        } else {
            match config.client_ta_key() {
                Ok(Some(_)) => println!("{} Found", CHECK),
                Ok(None) if config.ta_key_path().exists() => {
                    // (why: the reader's own reason, else empty)
                    let why = corevpn_config::generator::read_regular_file(
                        &config.ta_key_path(),
                        corevpn_config::TA_KEY_LIMIT,
                    )
                    .err()
                    .map_or_else(|| "empty".to_string(), |e| e.to_string());
                    println!("{} Unusable: {why} (tls_auth enabled)", WARN);
                    issues.push(format!(
                        "TLS auth key unusable ({why}): the server runs, and clients are \
                         issued, without tls-auth"
                    ));
                }
                Ok(None) => {
                    println!("{} Not found (tls_auth enabled)", WARN);
                    issues.push("TLS auth key missing but tls_auth is enabled".to_string());
                }
                // (this user's own lack of access says nothing of the
                // server's, which reads it as its own user)
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    println!("{} Cannot read it as this user ({e})", WARN);
                    notes.push(format!(
                        "TLS auth key not readable by this user ({e}): run doctor as root \
                         (or the server's user) to check it"
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                    println!("{} {e}", CROSS);
                    issues.push(format!(
                        "TLS auth key unusable ({e}): the server refuses to start on it; \
                         it must be a regular UTF-8 text file of at most 64 KiB holding one \
                         OpenVPN static key (check a mount first, else regenerate it with \
                         setup)"
                    ));
                }
                // (an I/O error, not the key's text: the storage or path to
                // look at, not a key to regenerate)
                Err(e) => {
                    println!("{} Cannot read it ({e})", CROSS);
                    issues.push(format!(
                        "TLS auth key cannot be read ({e}): the server cannot start until \
                         it can; check the file, its path and the storage"
                    ));
                }
            }
        }
    }
    // (these need no data directory: checked whatever it is)
    if let Ok(config) = &config_result {
        // Check network
        print!("Checking network configuration... ");
        if config.network.subnet.parse::<ipnet::Ipv4Net>().is_ok() {
            println!("{} Subnet valid", CHECK);
        } else {
            println!("{} Invalid subnet: {}", CROSS, config.network.subnet);
            issues.push("Fix subnet in configuration".to_string());
        }

        // Check port availability
        print!("Checking port {}... ", config.server.listen_addr.port());
        match std::net::UdpSocket::bind(config.server.listen_addr) {
            Ok(_) => println!("{} Available", CHECK),
            // (in use, e.g. by the running server, or this user may not
            // bind it: said, never a failure)
            Err(e) => {
                println!("{} {}", WARN, e);
                notes.push(if e.kind() == std::io::ErrorKind::AddrInUse {
                    format!(
                        "Port {} is in use (by the running server?)",
                        config.server.listen_addr.port()
                    )
                } else {
                    format!(
                        "Port {} could not be bound here ({e}): it may require root",
                        config.server.listen_addr.port()
                    )
                });
            }
        }
    }

    println!();

    if issues.is_empty() {
        println!("{} All checks passed!", style("SUCCESS").green().bold());
    } else {
        println!(
            "{} Found {} issue(s):",
            style("ISSUES").yellow().bold(),
            issues.len()
        );
        for (i, issue) in issues.iter().enumerate() {
            println!("  {}. {}", i + 1, issue);
        }
    }
    if !notes.is_empty() {
        println!("{} Not checked here:", style("NOTES").cyan().bold());
        for note in &notes {
            println!("  - {note}");
        }
    }

    Ok(issues)
}

/// The exit status of `clear-stale-lock` for the lock file at `path`, its
/// refusal said on stderr: 0 removed (or not there), 3 held, 4 replaced
/// meanwhile, 2 refused
fn clear_stale_lock_status(path: &Path) -> i32 {
    #[cfg(unix)]
    {
        stale_lock_status(path, corevpn_config::RevocationList::clear_stale_lock(path))
    }
    #[cfg(not(unix))]
    {
        eprintln!("{}: only on Unix", path.display());
        2
    }
}

/// The error for a revocation of `user` in the list at `path` that failed
/// with `e`: a lock another process holds says to try again, never taken
/// for a list that could not be written
fn revoke_failure(e: corevpn_config::ConfigError, path: &Path, user: &str) -> anyhow::Error {
    if corevpn_config::RevocationList::lock_denied(&e) {
        anyhow::anyhow!(
            "{e}: this user cannot open the lock file of {path:?} ({:?}) (e.g. one an \
             older install left another user's): give it to this user, or remove it; \
             {user:?} is NOT revoked",
            corevpn_config::RevocationList::lock_path_of(path)
        )
    } else if corevpn_config::RevocationList::lock_holds_data(&e)
        || corevpn_config::RevocationList::lock_is_bad(&e)
    {
        anyhow::anyhow!("{e}; {user:?} is NOT revoked")
    } else if corevpn_config::RevocationList::kept_changing(&e) {
        anyhow::anyhow!(
            "{e}: the lock file of {path:?} kept being replaced (e.g. a stale lock cleared \
             during an upgrade); {user:?} is NOT revoked: try again shortly"
        )
    } else if corevpn_config::RevocationList::queued_here(&e) {
        anyhow::anyhow!(
            "{e}: this process was busy with its own uses of {path:?} (e.g. many issues at \
             once, or a read slow on the list's mount); {user:?} is NOT revoked: try again \
             shortly, and check the list's mount if it persists"
        )
    } else if corevpn_config::RevocationList::held_by_another(&e) {
        anyhow::anyhow!(
            "{e}: another process (e.g. a revoke still running) holds the lock of {path:?}; \
             {user:?} is NOT revoked: try again shortly"
        )
    } else {
        anyhow::Error::new(e).context(format!("Failed to update {path:?}"))
    }
}

/// The proxies trusted to name a request's client: `flags` if any, else
/// `env` (COREVPN_WEB_TRUSTED_PROXIES), each an address or a CIDR,
/// separated by commas or spaces
fn trusted_proxy_list(
    flags: &[String],
    env: Result<String, std::env::VarError>,
) -> Result<Vec<ipnet::IpNet>> {
    let env = match env {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => String::new(),
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("COREVPN_WEB_TRUSTED_PROXIES is not valid UTF-8")
        }
    };
    let listed: Vec<&str> = if flags.is_empty() {
        env.split([',', ' ', '\t', '\n']).collect()
    } else {
        flags.iter().map(String::as_str).collect()
    };
    listed
        .into_iter()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| {
            p.parse::<ipnet::IpNet>()
                .or_else(|_| p.parse::<std::net::IpAddr>().map(ipnet::IpNet::from))
                .map(ipv4_as_such)
                .map_err(|_| {
                    anyhow::anyhow!("Trusted proxy {p:?} is neither an address nor a CIDR")
                })
        })
        .collect()
}

/// `net` as IPv4 if it is IPv4-mapped IPv6 (`::ffff:a.b.c.d/96+n`, as a
/// dual-stack listener logs an IPv4 peer): the web UI compares IPv4 peers
/// as such
fn ipv4_as_such(net: ipnet::IpNet) -> ipnet::IpNet {
    match net {
        ipnet::IpNet::V6(v6) if v6.prefix_len() >= 96 => v6
            .addr()
            .to_ipv4_mapped()
            .and_then(|v4| ipnet::Ipv4Net::new(v4, v6.prefix_len() - 96).ok())
            .map_or(net, ipnet::IpNet::V4),
        other => other,
    }
}

/// The web UI's session cookie mode: `flag` if given, else `env`
/// (COREVPN_WEB_SECURE_COOKIE, in any case; empty, as an environment file
/// may leave it, or unset: auto)
fn secure_cookie_mode(
    flag: Option<webui::csrf::SecureCookie>,
    env: Result<String, std::env::VarError>,
) -> Result<webui::csrf::SecureCookie> {
    use clap::ValueEnum as _;
    if let Some(mode) = flag {
        return Ok(mode);
    }
    // (one not UTF-8 refused, never quietly taken as unset: auto)
    let env = match env {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            anyhow::bail!("COREVPN_WEB_SECURE_COOKIE is not valid UTF-8: auto, always or never")
        }
    };
    match env.as_deref().map(str::trim) {
        None | Some("") => Ok(webui::csrf::SecureCookie::Auto),
        Some(value) => webui::csrf::SecureCookie::from_str(value, true).map_err(|_| {
            anyhow::anyhow!("COREVPN_WEB_SECURE_COOKIE={value:?} is none of auto, always or never")
        }),
    }
}

/// See [`clear_stale_lock_status`]: `outcome` what clearing it did
#[cfg(unix)]
fn stale_lock_status(
    path: &Path,
    outcome: corevpn_config::Result<corevpn_config::revocation::StaleLock>,
) -> i32 {
    use corevpn_config::revocation::StaleLock;
    match outcome {
        Ok(StaleLock::Removed | StaleLock::Gone) => 0,
        Ok(StaleLock::Held) => 3,
        Ok(StaleLock::Replaced) => {
            eprintln!(
                "{}: another file took its name meanwhile (e.g. a lock made by a \
                 process using the list now): left as it is",
                path.display()
            );
            4
        }
        Err(e) => {
            eprintln!("{}: {e}", path.display());
            2
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn trusted_proxies_come_from_the_flag_then_the_environment() {
        let net = |s: &str| s.parse::<ipnet::IpNet>().unwrap();
        assert_eq!(
            super::trusted_proxy_list(&["10.0.0.0/8".into()], Ok("192.0.2.1".into())).unwrap(),
            [net("10.0.0.0/8")]
        );
        assert_eq!(
            super::trusted_proxy_list(&[], Ok(" 192.0.2.1, fd00::/8 ".into())).unwrap(),
            [net("192.0.2.1/32"), net("fd00::/8")]
        );
        assert!(
            super::trusted_proxy_list(&[], Err(std::env::VarError::NotPresent))
                .unwrap()
                .is_empty()
        );
        assert!(super::trusted_proxy_list(&["proxy.local".into()], Ok(String::new())).is_err());
        // (IPv4-mapped, as a dual-stack listener logs one: taken as IPv4)
        assert_eq!(
            super::trusted_proxy_list(
                &["::ffff:127.0.0.1".into(), "::ffff:10.0.0.0/104".into()],
                Ok(String::new())
            )
            .unwrap(),
            [net("127.0.0.1/32"), net("10.0.0.0/8")]
        );
    }

    #[test]
    fn the_ca_is_read_for_the_salt_only_without_a_secret() {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.crt");
        std::fs::write(&ca, "certificate").unwrap();
        assert_eq!(
            super::ca_cert_for_salt(&ca, false).as_deref(),
            Some("certificate")
        );
        // (the secret set: no salt used, nothing read)
        assert_eq!(super::ca_cert_for_salt(&ca, true), None);
        assert_eq!(
            super::ca_cert_for_salt(&dir.path().join("none"), false),
            None
        );
    }

    #[test]
    fn a_cli_email_is_checked_as_the_web_ui_checks_one() {
        assert_eq!(super::cli_email(None).unwrap(), None);
        assert_eq!(super::cli_email(Some(" ".into())).unwrap(), None);
        assert_eq!(
            super::cli_email(Some("alice@example.com".into()))
                .unwrap()
                .as_deref(),
            Some("alice@example.com")
        );
        assert!(super::cli_email(Some("josé@example.com".into())).is_err());
    }

    #[test]
    fn the_cookie_mode_comes_from_the_flag_then_the_environment() {
        use super::webui::csrf::SecureCookie;
        let mode = |flag, env: Option<String>| {
            super::secure_cookie_mode(flag, env.ok_or(std::env::VarError::NotPresent))
        };
        assert_eq!(
            mode(Some(SecureCookie::Never), Some("always".into())).unwrap(),
            SecureCookie::Never
        );
        assert_eq!(
            mode(None, Some("Always".into())).unwrap(),
            SecureCookie::Always
        );
        assert_eq!(
            mode(None, Some(" never ".into())).unwrap(),
            SecureCookie::Never
        );
        assert_eq!(mode(None, Some(String::new())).unwrap(), SecureCookie::Auto);
        assert_eq!(mode(None, None).unwrap(), SecureCookie::Auto);
        assert!(mode(None, Some("bogus".into())).is_err());
        assert!(
            super::secure_cookie_mode(
                None,
                Err(std::env::VarError::NotUnicode(std::ffi::OsString::from(
                    "x"
                )))
            )
            .is_err()
        );
    }

    #[test]
    #[cfg(unix)]
    fn a_lock_replaced_meanwhile_is_never_said_removed() {
        use corevpn_config::revocation::StaleLock;
        let p = std::path::Path::new("x.json.lock");
        assert_eq!(super::stale_lock_status(p, Ok(StaleLock::Replaced)), 4);
        assert_eq!(super::stale_lock_status(p, Ok(StaleLock::Gone)), 0);
        assert_eq!(super::stale_lock_status(p, Ok(StaleLock::Removed)), 0);
        assert_eq!(super::stale_lock_status(p, Ok(StaleLock::Held)), 3);
    }

    #[cfg(unix)]
    #[test]
    fn clear_stale_lock_says_by_its_status_what_it_did() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("revoked-clients.json.lock");
        std::fs::write(&lock, b"").unwrap();
        assert_eq!(super::clear_stale_lock_status(&lock), 0);
        assert!(!lock.exists());
        assert_eq!(super::clear_stale_lock_status(&lock), 0);
        std::fs::write(&lock, b"").unwrap();
        let held = nix::fcntl::Flock::lock(
            std::fs::File::open(&lock).unwrap(),
            nix::fcntl::FlockArg::LockExclusiveNonblock,
        )
        .unwrap();
        assert_eq!(super::clear_stale_lock_status(&lock), 3);
        drop(held);
        std::fs::write(&lock, b"{}").unwrap();
        assert_eq!(super::clear_stale_lock_status(&lock), 2);
        assert!(lock.exists());
    }

    #[test]
    fn a_revoke_on_a_held_lock_says_to_try_again() {
        let path = std::path::Path::new("/l/revoked-clients.json");
        let held = super::revoke_failure(
            corevpn_config::ConfigError::IoError(std::io::ErrorKind::WouldBlock.into()),
            path,
            "alice",
        );
        assert!(format!("{held:#}").contains("try again"));
        let denied = super::revoke_failure(
            corevpn_config::ConfigError::IoError(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                corevpn_config::revocation::LockDenied("x".into()),
            )),
            path,
            "alice",
        );
        assert!(format!("{denied:#}").contains("give it to this user"));
        let unreadable = super::revoke_failure(
            corevpn_config::ConfigError::IoError(std::io::ErrorKind::PermissionDenied.into()),
            path,
            "alice",
        );
        assert!(!format!("{unreadable:#}").contains("give it to this user"));
        let other = super::revoke_failure(
            corevpn_config::ConfigError::IoError(std::io::ErrorKind::StorageFull.into()),
            path,
            "alice",
        );
        assert!(!format!("{other:#}").contains("try again"));
        let changing = super::revoke_failure(
            corevpn_config::ConfigError::IoError(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                corevpn_config::revocation::KeptChanging("x kept changing".into()),
            )),
            path,
            "alice",
        );
        assert!(format!("{changing:#}").contains("kept being replaced"));
        assert!(format!("{other:#}").contains("Failed to update"));
    }

    #[cfg(unix)]
    #[test]
    fn doctor_never_hangs_on_a_fifo_at_the_ca_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = corevpn_config::ServerConfig::default_config("");
        config.server.data_dir = dir.path().to_path_buf();
        nix::unistd::mkfifo(&config.ca_cert_path(), nix::sys::stat::Mode::S_IRWXU).unwrap();
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let _ = runtime.block_on(super::run_doctor(
                std::path::Path::new("x"),
                Ok(config),
                None,
                false,
            ));
            let _ = done.send(());
        });
        assert!(
            finished
                .recv_timeout(std::time::Duration::from_secs(20))
                .is_ok(),
            "doctor hung on the FIFO"
        );
    }

    /// The issues doctor finds for `config`
    fn doctor_issues(config: corevpn_config::ServerConfig) -> Vec<String> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(super::run_doctor(
                std::path::Path::new("x"),
                Ok(config),
                None,
                false,
            ))
            .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn a_data_directory_this_user_cannot_search_is_a_note_not_an_issue() {
        use std::os::unix::fs::PermissionsExt;
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir(&data).unwrap();
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o000)).unwrap();
        let mut config = corevpn_config::ServerConfig::default_config("");
        config.server.data_dir = data.clone();
        let issues = doctor_issues(config);
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(issues.is_empty(), "{issues:?}");
    }

    #[test]
    fn a_missing_ca_key_is_a_note_and_setup_never_advised_where_unsure() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = corevpn_config::ServerConfig::default_config("");
        config.server.data_dir = dir.path().to_path_buf();
        std::fs::write(config.ca_cert_path(), "c").unwrap();
        // (the web UI's, which a server's container never holds: a note)
        let issues = doctor_issues(config.clone());
        assert!(
            !issues.iter().any(|i| i.contains("No CA key")),
            "{issues:?}"
        );
        // (where the services take it unclear: a note, never a failure;
        // nor setup advised for a missing certificate)
        std::fs::remove_file(config.ca_cert_path()).unwrap();
        let issues = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(super::run_doctor(
                std::path::Path::new("x"),
                Ok(config),
                Some(("unclear".to_string(), false)),
                false,
            ))
            .unwrap();
        assert!(
            !issues.iter().any(|i| i.contains("No CA key")),
            "{issues:?}"
        );
        assert!(
            !issues.iter().any(|i| i.contains("corevpn-server setup")),
            "{issues:?}"
        );
    }

    fn doctor_with(
        config: corevpn_config::ServerConfig,
        environment_problem: Option<(String, bool)>,
        web_here: bool,
    ) -> Vec<String> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(super::run_doctor(
                std::path::Path::new("x"),
                Ok(config),
                environment_problem,
                web_here,
            ))
            .unwrap()
    }

    #[test]
    fn a_missing_ca_key_where_the_web_ui_runs_is_an_issue() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = corevpn_config::ServerConfig::default_config("");
        config.server.data_dir = dir.path().to_path_buf();
        let ca = corevpn_crypto::CertificateAuthority::new("CA", "Org", 30).unwrap();
        std::fs::write(config.ca_cert_path(), ca.certificate_pem()).unwrap();
        let issues = doctor_with(config.clone(), None, true);
        assert!(issues.iter().any(|i| i.contains("No CA key")), "{issues:?}");
        // (its place unclear: a note even there)
        let issues = doctor_with(config, Some(("unclear".to_string(), false)), true);
        assert!(
            !issues.iter().any(|i| i.contains("No CA key")),
            "{issues:?}"
        );
    }

    #[test]
    fn an_environment_client_would_refuse_is_an_issue_unreadable_a_note() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = corevpn_config::ServerConfig::default_config("");
        config.server.data_dir = dir.path().to_path_buf();
        let refused = doctor_with(
            config.clone(),
            Some(("refused here".to_string(), true)),
            false,
        );
        assert!(refused.iter().any(|i| i == "refused here"), "{refused:?}");
        let unreadable = doctor_with(config, Some(("unreadable".to_string(), false)), false);
        assert!(
            !unreadable.iter().any(|i| i == "unreadable"),
            "{unreadable:?}"
        );
    }

    #[test]
    fn a_ca_key_that_opens_but_is_no_text_is_an_issue() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = corevpn_config::ServerConfig::default_config("");
        config.server.data_dir = dir.path().to_path_buf();
        let ca = corevpn_crypto::CertificateAuthority::new("CA", "Org", 30).unwrap();
        std::fs::write(config.ca_cert_path(), ca.certificate_pem()).unwrap();
        std::fs::write(config.ca_key_path(), [0x30u8, 0x82, 0xff, 0xfe]).unwrap();
        let issues = doctor_with(config, None, true);
        assert!(
            issues.iter().any(|i| i.contains("Cannot read the CA key")),
            "{issues:?}"
        );
    }

    #[test]
    fn a_ca_certificate_not_valid_yet_is_never_a_reason_for_a_new_ca() {
        let path = std::path::Path::new("/var/lib/corevpn/ca.crt");
        let said = super::ca_certificate_advice(
            path,
            &corevpn_crypto::CryptoError::CertificateError("Certificate not yet valid".into()),
        );
        assert!(!said.contains("run setup"), "{said}");
        assert!(said.contains("clock"), "{said}");
        let said = super::ca_certificate_advice(
            path,
            &corevpn_crypto::CryptoError::CertificateError("Certificate expired".into()),
        );
        assert!(said.contains("run setup"), "{said}");
    }

    #[test]
    fn a_ca_key_that_is_not_the_certificates_is_an_issue() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = corevpn_config::ServerConfig::default_config("");
        config.server.data_dir = dir.path().to_path_buf();
        let ca = corevpn_crypto::CertificateAuthority::new("CA", "Org", 30).unwrap();
        let other = corevpn_crypto::CertificateAuthority::new("Other", "Org", 30).unwrap();
        std::fs::write(config.ca_cert_path(), ca.certificate_pem()).unwrap();
        std::fs::write(config.ca_key_path(), ca.private_key_pem()).unwrap();
        let issues = doctor_with(config.clone(), None, true);
        assert!(
            !issues.iter().any(|i| i.contains("cannot issue")),
            "{issues:?}"
        );
        std::fs::write(config.ca_key_path(), other.private_key_pem()).unwrap();
        let issues = doctor_with(config.clone(), None, true);
        // (its place unconfirmed: the pair still checked)
        let unsure = doctor_with(config.clone(), Some(("unclear".to_string(), false)), true);
        assert!(
            unsure.iter().any(|i| i.contains("cannot issue")),
            "{unsure:?}"
        );
        assert!(
            issues.iter().any(|i| i.contains("cannot issue")),
            "{issues:?}"
        );
        // (a certificate not to issue from, its own key beside it: said of
        // the certificate alone, the key never blamed)
        let relabelled = ca
            .certificate_pem()
            .replace("CERTIFICATE-----", "TRUSTED CERTIFICATE-----");
        std::fs::write(config.ca_cert_path(), relabelled).unwrap();
        std::fs::write(config.ca_key_path(), ca.private_key_pem()).unwrap();
        let issues = doctor_with(config, None, true);
        assert!(
            !issues.iter().any(|i| i.contains("cannot issue with")),
            "{issues:?}"
        );
        assert!(
            issues.iter().any(|i| i.contains("CA certificate")),
            "{issues:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_ca_certificate_this_user_cannot_see_is_never_taken_as_none() {
        use std::os::unix::fs::PermissionsExt;
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let hidden = dir.path().join("hidden");
        std::fs::create_dir(&hidden).unwrap();
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o000)).unwrap();
        let said = super::missing_ca_key(&dir.path().join("ca.key"), &hidden.join("ca.crt"));
        std::fs::set_permissions(&hidden, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!said.contains("run setup"), "{said}");
    }

    #[test]
    fn a_port_the_running_server_holds_is_no_issue() {
        let held = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut config = corevpn_config::ServerConfig::default_config("");
        config.server.data_dir = dir.path().to_path_buf();
        config.server.listen_addr = held.local_addr().unwrap();
        let issues = doctor_issues(config);
        assert!(!issues.iter().any(|i| i.contains("Port")), "{issues:?}");
    }

    #[cfg(unix)]
    #[test]
    fn doctor_never_advises_setup_over_a_pki_it_cannot_see() {
        let setup = |issues: &[String]| issues.iter().any(|i| i.contains("corevpn-server setup"));
        let dir = tempfile::tempdir().unwrap();
        let mut config = corevpn_config::ServerConfig::default_config("");
        config.server.data_dir = dir.path().to_path_buf();
        // (none there: setup advised)
        assert!(setup(&doctor_issues(config.clone())));
        // (none beside a CA key, or a link to nothing: never setup)
        std::fs::write(config.ca_key_path(), "k").unwrap();
        let issues = doctor_issues(config.clone());
        assert!(!setup(&issues), "{issues:?}");
        std::fs::remove_file(config.ca_key_path()).unwrap();
        std::os::unix::fs::symlink(dir.path().join("gone"), config.ca_cert_path()).unwrap();
        let issues = doctor_issues(config.clone());
        assert!(!setup(&issues), "{issues:?}");
        std::fs::remove_file(config.ca_cert_path()).unwrap();
        // (a link that loops: its error said, never setup)
        std::os::unix::fs::symlink(config.ca_cert_path(), config.ca_cert_path()).unwrap();
        let issues = doctor_issues(config.clone());
        assert!(!setup(&issues), "{issues:?}");
        assert!(
            issues
                .iter()
                .any(|i| i.contains("Cannot read the CA certificate")),
            "{issues:?}"
        );
        // (a data directory that is a link to nothing: never setup)
        let mut linked = config.clone();
        linked.server.data_dir = dir.path().join("unmounted");
        std::os::unix::fs::symlink(dir.path().join("mnt"), &linked.server.data_dir).unwrap();
        let issues = doctor_issues(linked);
        assert!(!setup(&issues), "{issues:?}");
        assert!(
            issues.iter().any(|i| i.contains("link to nothing")),
            "{issues:?}"
        );
        // (a relative data_dir, checked away from `/`, where the tests
        // never run: refused, never setup)
        config.server.data_dir = std::path::PathBuf::from("var/lib/corevpn");
        config.network.subnet = "not a subnet".to_string();
        let issues = doctor_issues(config);
        assert!(!setup(&issues), "{issues:?}");
        // (the checks that need no data directory still made)
        assert!(issues.iter().any(|i| i.contains("subnet")), "{issues:?}");
    }

    #[test]
    fn a_missing_ca_key_beside_a_certificate_is_to_be_restored_not_set_up() {
        let dir = tempfile::tempdir().unwrap();
        let (key, cert) = (dir.path().join("ca.key"), dir.path().join("ca.crt"));
        assert!(super::missing_ca_key(&key, &cert).contains("run setup"));
        std::fs::write(&cert, "c").unwrap();
        let said = super::missing_ca_key(&key, &cert);
        assert!(
            !said.contains("run setup") && said.contains("restore"),
            "{said}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_ca_certificate_nothing_can_be_issued_from_is_said_at_the_web_uis_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ca.crt");
        let key = dir.path().join("ca.key");
        let problem = |path: &std::path::Path| super::ca_certificate_problem(path, &key);
        // (none, nor a CA key: nothing said here, the CA key's check says it)
        assert_eq!(problem(&path), None);
        // (none beside a CA key: said)
        std::fs::write(&key, "k").unwrap();
        let said = problem(&path).unwrap();
        assert!(said.contains("No CA certificate"), "{said}");
        // (a CA key that cannot be looked at: said too)
        std::fs::remove_file(&key).unwrap();
        let blocked = dir.path().join("blocked");
        std::fs::create_dir(&blocked).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let unseen = super::ca_certificate_problem(&path, &blocked.join("ca.key"));
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o700)).unwrap();
        // (root looks anyway: there it is missing)
        if !nix::unistd::geteuid().is_root() {
            assert!(
                unseen
                    .as_ref()
                    .is_some_and(|s| s.contains("No CA certificate"))
            );
            // (the key never said to be there, unseen)
            assert!(
                unseen.is_some_and(|s| s.contains("could not be told")),
                "the key said to be there"
            );
        }
        std::fs::write(&key, "k").unwrap();
        let ca = corevpn_crypto::CertificateAuthority::new("CA", "Org", 30).unwrap();
        std::fs::write(&path, ca.certificate_pem()).unwrap();
        assert_eq!(problem(&path), None);
        let relabelled = ca
            .certificate_pem()
            .replace("CERTIFICATE-----", "TRUSTED CERTIFICATE-----");
        std::fs::write(&path, relabelled).unwrap();
        let said = problem(&path).unwrap();
        assert!(said.contains("run setup"), "{said}");
        // (a directory there: said too, never silently)
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let said = problem(&path).unwrap();
        assert!(said.contains("Cannot read"), "{said}");
    }
}

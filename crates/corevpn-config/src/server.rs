//! Server Configuration

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use ipnet::{Ipv4Net, Ipv6Net};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

use crate::{ConfigError, Result};

/// Main server configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Server settings
    pub server: ServerSettings,
    /// Network settings
    pub network: NetworkSettings,
    /// Security settings
    pub security: SecuritySettings,
    /// OAuth2 settings
    #[serde(default)]
    pub oauth: Option<OAuthSettings>,
    /// Logging settings
    #[serde(default)]
    pub logging: LoggingSettings,
    /// Admin API settings
    #[serde(default)]
    pub admin: AdminSettings,
    /// Audit logging settings (SIEM/cloud integration)
    #[serde(default)]
    pub audit: AuditSettings,
}

/// Server network settings
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerSettings {
    /// Listen address for VPN (UDP)
    #[serde(default = "default_listen_addr")]
    pub listen_addr: SocketAddr,
    /// Listen address for TCP (optional fallback)
    #[serde(default)]
    pub tcp_listen_addr: Option<SocketAddr>,
    /// Public hostname/IP for client configs
    pub public_host: String,
    /// Protocol (udp, tcp, or both)
    #[serde(default = "default_protocol")]
    pub protocol: String,
    /// Maximum concurrent clients
    #[serde(default = "default_max_clients")]
    pub max_clients: u32,
    /// Data directory
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    /// Idle timeout in seconds before a connection is dropped (0 = no idle timeout)
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout_sec: u64,
    /// A random value setup writes, unique to this install: with the public
    /// host, the salt of the web UI's CSRF key where no
    /// `COREVPN_WEB_CSRF_KEY` is set, so installs sharing a host name never
    /// share one (none, e.g. a config written before it: the host alone)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_ui_salt: Option<String>,
}

fn default_idle_timeout() -> u64 {
    300 // 5 minutes
}

fn default_listen_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1194)
}

fn default_protocol() -> String {
    "udp".to_string()
}

fn default_max_clients() -> u32 {
    1000
}

/// The value `file` (a systemd environment file or OpenRC conf.d file) gives
/// `var` (its last assignment, quotes removed), if any. A missing file sets
/// nothing; one that cannot be read is an error (it may set `var`). An
/// empty value sets nothing, as the install tools read it (see
/// [`env_file_assignment`] for systemd, which passes it on).
pub fn env_file_value(file: &Path, var: &str) -> std::io::Result<Option<String>> {
    Ok(env_file_assignment(file, var)?.filter(|v| !v.is_empty()))
}

/// [`env_file_value`], read as OpenRC's shell reads it (`openrc`) or as
/// systemd does, whichever runs here
pub fn env_file_value_as(file: &Path, var: &str, openrc: bool) -> std::io::Result<Option<String>> {
    Ok(env_file_assignment_as(file, var, openrc)?.filter(|v| !v.is_empty()))
}

/// The file older OpenRC conf.d templates told admins to source for the
/// web UI's password (`. /etc/corevpn/admin-password`)
const ADMIN_PASSWORD_FILE: &str = "/etc/corevpn/admin-password";

/// `bytes`, an OpenRC conf.d file, with each line that only sources
/// `sourced` (`. FILE`, as older templates suggested) made an empty one
/// where that file, as the shell runs it, plainly sets nothing for `var`:
/// a regular file, not a link, of at most 1 MiB, never naming `var`, clear
/// for it as an OpenRC file is read. Else kept (a command, unclear): its
/// values are never taken, as the upgrade helper could not rewrite them
/// there. Line numbers stay those of the file.
fn clear_sourced(bytes: Vec<u8>, sourced: &Path, var: &str) -> Vec<u8> {
    let sources = |line: &[u8]| {
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let blank = |b: &u8| *b == b' ' || *b == b'\t';
        let start = line.iter().position(|b| !blank(b)).unwrap_or(line.len());
        let end = line
            .iter()
            .rposition(|b| !blank(b))
            .map_or(start, |e| e + 1);
        let line = &line[start..end.max(start)];
        let rest = line.strip_prefix(b".");
        rest.filter(|r| r.first().is_some_and(blank))
            .is_some_and(|r| {
                let at = r.iter().position(|b| !blank(b)).unwrap_or(r.len());
                &r[at..] == sourced.as_os_str().as_encoded_bytes()
            })
    };
    if !bytes.split_inclusive(|&b| b == b'\n').any(sources) {
        return bytes;
    }
    let sets_nothing = std::fs::symlink_metadata(sourced).is_ok_and(|m| m.is_file())
        && crate::generator::open_regular_file(sourced)
            .and_then(|opened| {
                use std::io::Read;
                let mut text = Vec::new();
                opened.take((1 << 20) + 1).read_to_end(&mut text)?;
                Ok(text)
            })
            .ok()
            .filter(|text| text.len() <= 1 << 20)
            // (a line that is not UTF-8, e.g. a Latin-1 password, read
            // with U+FFFD for its bytes, as the helper reads it bytewise:
            // `var`'s ASCII name is kept, so one naming it still counts)
            .map(|text| String::from_utf8_lossy(&text).into_owned())
            .is_some_and(|text| {
                !text.contains(var) && env_text_scan(&text, var, true) == (None, false, None)
            });
    if !sets_nothing {
        return bytes;
    }
    let mut out = Vec::with_capacity(bytes.len());
    for line in bytes.split_inclusive(|&b| b == b'\n') {
        if sources(line) {
            if line.ends_with(b"\n") {
                out.push(b'\n');
            }
        } else {
            out.extend_from_slice(line);
        }
    }
    out
}

#[cfg(all(test, unix))]
#[test]
fn the_password_file_older_templates_sourced_sets_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let sourced = dir.path().join("admin-password");
    let line = [b". ", sourced.as_os_str().as_encoded_bytes(), b"\n"].concat();
    let confd = [b"COREVPN_WEB_LISTEN=127.0.0.1:8080\n", &line[..], b"X=1\n"].concat();
    let clear = |bytes: &[u8]| clear_sourced(bytes.to_vec(), &sourced, "COREVPN_CA_KEY");
    // (missing: kept, a command, unclear)
    assert_eq!(clear(&confd), confd);
    assert!(
        env_text_scan(
            &String::from_utf8(confd.clone()).unwrap(),
            "COREVPN_CA_KEY",
            true
        )
        .1
    );
    // (the password alone: an empty line in its place, numbers kept)
    std::fs::write(&sourced, "COREVPN_ADMIN_PASSWORD=s3cret").unwrap();
    assert_eq!(
        clear(&confd),
        b"COREVPN_WEB_LISTEN=127.0.0.1:8080\n\nX=1\n".to_vec()
    );
    // (one setting the CA key, or naming it, or unclear: kept, never read)
    // (a Latin-1 password: still the password alone)
    std::fs::write(&sourced, b"COREVPN_ADMIN_PASSWORD=caf\xe9\n").unwrap();
    assert_eq!(
        clear(&confd),
        b"COREVPN_WEB_LISTEN=127.0.0.1:8080\n\nX=1\n".to_vec()
    );
    // (one beside it setting the CA key: kept)
    std::fs::write(&sourced, b"P=caf\xe9\nCOREVPN_CA_KEY=/k\n").unwrap();
    assert_eq!(clear(&confd), confd);
    for text in [
        "COREVPN_CA_KEY=/srv/ca.key\n",
        "# COREVPN_CA_KEY\n",
        "P=s3cret; eval X=1\n",
    ] {
        std::fs::write(&sourced, text).unwrap();
        assert_eq!(clear(&confd), confd, "{text}");
    }
    // (a link: kept, as the upgrade helper keeps it)
    std::fs::write(dir.path().join("real"), "P=1\n").unwrap();
    std::fs::remove_file(&sourced).unwrap();
    std::os::unix::fs::symlink(dir.path().join("real"), &sourced).unwrap();
    assert_eq!(clear(&confd), confd);
    std::fs::remove_file(&sourced).unwrap();
    std::fs::write(&sourced, "P=1\n").unwrap();
    // (blanks and tabs around it: the same line; a carriage return, which
    // the shell takes as part of the name, another file; another file
    // sourced, or a command around it: kept)
    let tabbed = [b" .\t", sourced.as_os_str().as_encoded_bytes(), b" \t\n"].concat();
    assert_eq!(clear(&tabbed), b"\n".to_vec());
    for kept in [
        [b". ", sourced.as_os_str().as_encoded_bytes(), b"\r\n"].concat(),
        b". /etc/other\n".to_vec(),
        [b"x; . ", sourced.as_os_str().as_encoded_bytes(), b"\n"].concat(),
    ] {
        assert_eq!(clear(&kept), kept);
    }
}

/// Whether `text`, the lines of an environment file so far, leaves a value
/// open for the next line, as setup reads it: a trailing backslash outside
/// a comment, or a quote (under OpenRC a comment ending in a backslash
/// carries nothing on)
#[cfg(test)]
fn text_leaves_open(text: &str, openrc: bool) -> bool {
    text.split_inclusive('\n')
        .fold(None, |open, line| line_leaves_open(line, open, openrc))
        .is_some()
}

/// What `line` (with its line end, if any) leaves open for the next, given
/// what the lines before left `open`: see [`env_line_leaves_open`]
fn line_leaves_open(line: &str, open: Option<char>, openrc: bool) -> Option<char> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    env_line_leaves_open(line.strip_suffix('\r').unwrap_or(line), open, openrc)
}

/// As [`env_file_value`], an empty value included (`VAR=`): systemd passes
/// one on, overriding an earlier file's or `Environment=`. Read as the init
/// system running here reads it (OpenRC's shell where /run/openrc is):
/// where the caller knows which reads `file`, see [`env_file_assignment_as`]
pub fn env_file_assignment(file: &Path, var: &str) -> std::io::Result<Option<String>> {
    env_file_assignment_as(file, var, Path::new("/run/openrc").is_dir())
}

/// [`env_file_assignment`], read as OpenRC's shell reads it (`openrc`) or
/// as systemd does
pub fn env_file_assignment_as(
    file: &Path,
    var: &str,
    openrc: bool,
) -> std::io::Result<Option<String>> {
    // (never blocking on a FIFO, only a regular file, and bounded: a file
    // planted in an instance's directory cannot hang or swamp the reader)
    const LIMIT: u64 = 1 << 20;
    let bytes = match crate::generator::open_regular_file(file) {
        Ok(opened) => {
            use std::io::Read;
            let mut bytes = Vec::new();
            opened.take(LIMIT + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > LIMIT {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("{}: larger than {LIMIT} bytes", file.display()),
                ));
            }
            bytes
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    // (a line that is not UTF-8, e.g. another variable's Latin-1 password,
    // is skipped, as the services' shell reads the file byte by byte; only
    // one that may set `var` is an error)
    // (what the lines so far leave open for the next, kept up to date line
    // by line: never a rescan of them all, which a file of many such lines
    // would make take hours)
    // (the one command older conf.d templates suggested: read as setting
    // nothing where the file it sources plainly sets nothing for `var`)
    let bytes = if openrc {
        clear_sourced(bytes, Path::new(ADMIN_PASSWORD_FILE), var)
    } else {
        bytes
    };
    let mut text = String::with_capacity(bytes.len());
    let mut open = None;
    for line in bytes.split_inclusive(|&b| b == b'\n') {
        match std::str::from_utf8(line) {
            Ok(line) => {
                text.push_str(line);
                open = line_leaves_open(line, open, openrc);
            }
            Err(_) => {
                // (one assigning `var`, or continuing the line before,
                // which may: a comment or another variable is skipped)
                let lossy = String::from_utf8_lossy(line);
                let rest = lossy.trim_start();
                let rest = rest
                    .strip_prefix("export")
                    .filter(|r| r.starts_with([' ', '\t']))
                    .map_or(rest, str::trim_start);
                let assigns = rest
                    .strip_prefix(var)
                    .is_some_and(|r| r.trim_start().starts_with('='));
                // (the lines before leave a value open, as setup reads them:
                // a trailing backslash outside a comment, or a quote; a
                // comment ending in one, under OpenRC, carries nothing on)
                // (a systemd comment ending in a backslash carries no value
                // on: older systemd reads the next line as more comment,
                // newer ones read it fresh, checked as any line is)
                let continues = matches!(open, Some('"' | '\'' | '\\'));
                if assigns || continues {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "{}: the line that may set {var} is not UTF-8",
                            file.display()
                        ),
                    ));
                }
                // (kept, each invalid byte U+FFFD, its ASCII as it is:
                // its quotes and backslashes still count, e.g. `PASS="caf<E9>`
                // opening a quote the next line carries on)
                text.push_str(&lossy);
                open = line_leaves_open(&lossy, open, openrc);
            }
        }
    }
    // (systemd may ignore an `export` line: which value the units get is
    // unclear, so the caller is told, never left to guess)
    if !openrc && exports(&text, var) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "{} sets {var} on an `export` line, which systemd may ignore: remove \
                 `export` there",
                file.display()
            ),
        ));
    }
    let (value, as_written, at) = env_text_scan(&text, var, openrc);
    // (a quoted value followed by other text, kept as written: systemd reads
    // it otherwise, so the caller is told, never left to guess)
    if as_written && value.is_some() {
        // (by its number, never its text, which may hold a secret)
        let line = at.map_or_else(String::new, |n| format!(" (line {n})"));
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "{}{line} may set {var} in a way the services read otherwise than \
                 setup can (text after a closing quote; shell syntax their shell \
                 expands or reads, e.g. `$`, a backslash or `;`; or, under OpenRC, \
                 a line other than plain `NAME=value` assignments, e.g. a command, \
                 or another mention of {var}): write the plain path, quoted as a \
                 whole if at all, with nothing the shell expands, on a line of \
                 its own",
                file.display()
            ),
        ));
    }
    Ok(value)
}

/// Whether `path` is a mount point of its own (e.g. a file bind-mounted
/// into a container), as /proc/self/mountinfo lists them; false where that
/// cannot be told
pub fn is_mount_point(path: &Path) -> bool {
    let Ok(real) = path.canonicalize() else {
        return false;
    };
    // (bytes, never text: one mount whose name is not UTF-8 never hides
    // every other)
    let Ok(info) = std::fs::read("/proc/self/mountinfo") else {
        return false;
    };
    lists_mount_point(&info, &real)
}

/// Whether mountinfo `info` lists `real` as a mount point, compared byte
/// for byte
fn lists_mount_point(info: &[u8], real: &Path) -> bool {
    #[cfg(unix)]
    let real = std::os::unix::ffi::OsStrExt::as_bytes(real.as_os_str()).to_vec();
    #[cfg(not(unix))]
    let real = real.to_string_lossy().into_owned().into_bytes();
    info.split(|&b| b == b'\n')
        .filter_map(|line| line.split(|&b| b == b' ').nth(4))
        .any(|point| unescape_mountinfo(point) == real)
}

/// A mountinfo field with its octal escapes (`\040` for a blank) decoded
fn unescape_mountinfo(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // (three octal digits, a byte's worth: \000 to \377; any other
        // backslash kept as it is)
        let octal = bytes
            .get(i + 1..i + 4)
            .filter(|d| d.iter().all(|b| (b'0'..=b'7').contains(b)))
            .and_then(|d| {
                let value = d
                    .iter()
                    .fold(0u32, |value, digit| value * 8 + u32::from(digit - b'0'));
                u8::try_from(value).ok()
            });
        match (bytes[i], octal) {
            (b'\\', Some(byte)) => {
                out.push(byte);
                i += 4;
            }
            (b, _) => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

/// Whether `text` assigns `var` on an `export` line
fn exports(text: &str, var: &str) -> bool {
    text.lines().any(|line| {
        line.trim()
            .strip_prefix("export")
            .filter(|rest| rest.starts_with(char::is_whitespace))
            .and_then(|rest| rest.trim_start().strip_prefix(var))
            .is_some_and(|rest| rest.trim_start().starts_with('='))
    })
}

/// Whether a config's text has nothing but blanks and comments
fn is_blank_config(text: &str) -> bool {
    text.lines()
        .map(str::trim)
        .all(|line| line.is_empty() || line.starts_with('#'))
}

/// Whether two paths name one place, each resolved as the kernel opens it
/// (from the current directory if relative)
pub fn same_place(a: &Path, b: &Path) -> bool {
    joined(a, Path::new(".")) == joined(b, Path::new("."))
}

/// The value environment file `text` gives `var`, as `env_file_value`;
/// with `openrc`, as the OpenRC services' shell reads it (an unquoted value
/// ends at a blank before `#`)
#[cfg(test)]
fn env_text_value(text: &str, var: &str, openrc: bool) -> Option<String> {
    env_text_value_as_written(text, var, openrc).0
}

#[cfg(test)]
#[test]
fn a_tilde_the_shell_expands_after_a_colon_is_kept_as_written() {
    // (under OpenRC: after an unquoted `:`, as at the start)
    for text in [
        "COREVPN_CA_KEY=/srv/a:~web/ca.key\n",
        "COREVPN_CA_KEY=\"/srv/a\":~web/ca.key\n",
        "COREVPN_CA_KEY=~web/ca.key\n",
    ] {
        assert!(env_text_scan(text, "COREVPN_CA_KEY", true).1, "{text}");
    }
    // (quoted, or not after a colon: as written)
    for (text, value) in [
        (
            "COREVPN_CA_KEY=\"/srv/a:~web/ca.key\"\n",
            "/srv/a:~web/ca.key",
        ),
        ("COREVPN_CA_KEY=/srv/a~web/ca.key\n", "/srv/a~web/ca.key"),
    ] {
        assert_eq!(
            env_text_scan(text, "COREVPN_CA_KEY", true),
            (Some(value.to_string()), false, Some(1)),
            "{text}"
        );
    }
    // (systemd expands no tilde)
    assert_eq!(
        env_text_value(
            "COREVPN_CA_KEY=/srv/a:~web/ca.key\n",
            "COREVPN_CA_KEY",
            false
        )
        .as_deref(),
        Some("/srv/a:~web/ca.key")
    );
}

#[cfg(test)]
#[test]
fn only_the_shells_blanks_start_a_comment() {
    // (U+00A0 is part of the word to the shell: the value is not cut
    // there, and is refused as one setup cannot read as the shell does)
    let text = "COREVPN_CA_KEY=/k/a\u{a0}#b\n";
    let (value, as_written) = env_text_value_as_written(text, "COREVPN_CA_KEY", true);
    assert_eq!(value.as_deref(), Some("/k/a\u{a0}#b"));
    assert!(as_written);
    assert_eq!(
        env_text_value("COREVPN_CA_KEY=/k/a #b\n", "COREVPN_CA_KEY", true).as_deref(),
        Some("/k/a")
    );
    // (after a quoted value, or at its end, under either init system)
    for openrc in [true, false] {
        for text in [
            "COREVPN_CA_KEY=\"/k/a\"\u{a0}#b\n",
            "COREVPN_CA_KEY=/k/a\u{a0}\n",
            "COREVPN_CA_KEY='/k/a'\u{2003}\n",
        ] {
            let (value, as_written) = env_text_value_as_written(text, "COREVPN_CA_KEY", openrc);
            assert!(value.is_some() && as_written, "{text:?} {openrc}");
        }
    }
    // (nor does one start a word for a continued line's comment)
    assert_eq!(env_line_leaves_open("A=x\u{a0}#\\", None, true), Some('\\'));
}

#[cfg(all(test, unix))]
#[test]
fn an_environment_file_that_is_no_regular_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("environment");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    assert!(env_file_assignment(&fifo, "COREVPN_CA_KEY").is_err());
    let big = dir.path().join("big");
    std::fs::write(&big, vec![b'#'; (1 << 20) + 1]).unwrap();
    assert!(env_file_assignment(&big, "COREVPN_CA_KEY").is_err());
}

#[cfg(test)]
#[test]
fn a_comment_ending_in_a_backslash_carries_no_line_on_under_openrc() {
    // (as env_file_assignment decides for a line that is not UTF-8)
    assert!(!text_leaves_open("# path like C:\\\n", true));
    // (systemd before v254 carries it on: taken as open)
    assert!(text_leaves_open("# path like C:\\\n", false));
    assert!(text_leaves_open("A=x\\\n", true));
    assert!(text_leaves_open("A=\"x\n", true));
    assert!(!text_leaves_open("A=\"x\nB=y\"\n", true));
}

#[cfg(test)]
#[test]
fn many_lines_that_are_not_utf8_are_read_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("environment");
    // (about half a million: read line by line, never each rescanning all)
    std::fs::write(&file, b"\xff\n".repeat(500_000)).unwrap();
    let started = std::time::Instant::now();
    assert_eq!(env_file_value(&file, "COREVPN_CA_KEY").unwrap(), None);
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    // (one opening a quote: the next line carried on, may set it)
    std::fs::write(&file, b"PASS=\"caf\xe9\nCOREVPN_CA_KEY=/k\"\n").unwrap();
    let read = env_file_value(&file, "COREVPN_CA_KEY");
    assert!(!matches!(read, Ok(Some(ref v)) if v == "/k"), "{read:?}");
    // (and another line that is not UTF-8 inside that quote: part of the
    // value it carries on, which may be this one's, refused)
    std::fs::write(&file, b"PASS=\"caf\xe9\nx\xff\n\"\n").unwrap();
    assert!(env_file_value(&file, "COREVPN_CA_KEY").is_err());
    // (after a comment ending in a backslash: another variable's)
    std::fs::write(&file, b"# note \\\nPASS=caf\xe9\n").unwrap();
    assert_eq!(env_file_value(&file, "COREVPN_CA_KEY").unwrap(), None);
}

#[cfg(test)]
#[test]
fn a_file_is_read_as_the_init_system_named_reads_it() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("environment");
    // (a blank in an unquoted value: systemd takes it as written, the
    // shell as a command run with VAR set, refused)
    std::fs::write(&file, "COREVPN_CA_KEY=/srv/ca key.pem\n").unwrap();
    assert_eq!(
        env_file_value_as(&file, "COREVPN_CA_KEY", false)
            .unwrap()
            .as_deref(),
        Some("/srv/ca key.pem")
    );
    assert!(env_file_value_as(&file, "COREVPN_CA_KEY", true).is_err());
}

#[cfg(test)]
#[test]
fn an_empty_assignment_is_kept_only_where_asked() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("environment");
    std::fs::write(&file, "COREVPN_CA_KEY=\n").unwrap();
    assert_eq!(env_file_value(&file, "COREVPN_CA_KEY").unwrap(), None);
    assert_eq!(
        env_file_assignment(&file, "COREVPN_CA_KEY")
            .unwrap()
            .as_deref(),
        Some("")
    );
    assert_eq!(
        env_file_assignment(&file, "COREVPN_REVOCATION_LIST").unwrap(),
        None
    );
    // (under OpenRC, `VAR=` then a blank and a comment, or blanks alone,
    // sets it to nothing too, as the shell does)
    for text in ["COREVPN_USER= # default\n", "COREVPN_USER= \n"] {
        assert_eq!(
            env_text_scan(text, "COREVPN_USER", true),
            (Some(String::new()), false, Some(1)),
            "{text}"
        );
    }
}

/// Under OpenRC, whether logical `line` (lines it carries on joined, by
/// `\n`) is outside the plain form setup reads, as the services' shell
/// reads it: read by what it allows, never by guessing what the shell does
/// otherwise. Allowed: a blank line or a comment; words that are each a
/// `NAME=value` assignment; or `export` or `readonly` and words that are
/// each a name or such an assignment. Anything else is a command, which
/// may set anything (e.g. `. file`, `unset VAR`, `if …; then`, `{`), as is
/// any `;`, `&`, `|`, `(`, `)`, `<`, `>` or backquote outside quotes and
/// `$(…)`. Within that form `var` may appear only as the name of the
/// assignment opening the line (after `export`), as a bare name after
/// `export` (never `readonly`, after which the shell refuses a later
/// assignment this reading would take), and else only as a read
/// (`$VAR`, `${VAR}`): any other mention, e.g. `A=1 VAR=x`, `readonly
/// VAR=x`, `X="a VAR=b"` or `X=$((VAR=1))`, is unclear too. That opening
/// assignment's own value is the caller's to read.
fn openrc_line_unclear(line: &str, var: &str) -> bool {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let is_name = |w: &str| {
        w.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && w.chars().all(ident)
    };
    // (the words as the shell splits them, as written, quotes and all)
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    // (inside `$(…)` or `$((…))`, whose parentheses count)
    let mut depth = 0usize;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            word.push(c);
            if c == q {
                quote = None;
            } else if q == '"' && c == '\\' {
                word.extend(chars.next());
            }
            continue;
        }
        if c == '\\' {
            // (an escaped newline joins the lines; anything else escaped is
            // part of the word)
            match chars.next() {
                Some('\n') => {}
                next => {
                    in_word = true;
                    word.push(c);
                    word.extend(next);
                }
            }
            continue;
        }
        if c == '"' || c == '\'' {
            in_word = true;
            quote = Some(c);
            word.push(c);
            continue;
        }
        if depth > 0 {
            word.push(c);
            if c == '(' {
                depth += 1;
            } else if c == ')' {
                depth -= 1;
            }
            continue;
        }
        if c == '$' && chars.peek() == Some(&'(') {
            in_word = true;
            word.push(c);
            word.extend(chars.next());
            depth = 1;
            continue;
        }
        if c == '#' && !in_word {
            break;
        }
        // (blanks as the shell splits on them: space, tab and newline,
        // never other spaces, e.g. U+00A0, which are part of a word)
        if matches!(c, ' ' | '\t' | '\n') {
            if in_word {
                words.push(std::mem::take(&mut word));
                in_word = false;
            }
            continue;
        }
        if matches!(c, ';' | '&' | '|' | '(' | ')' | '<' | '>' | '`') {
            return true;
        }
        in_word = true;
        word.push(c);
    }
    // (a quote or `$(` never closed: the shell fails on it)
    if quote.is_some() || depth > 0 {
        return true;
    }
    if in_word {
        words.push(word);
    }
    let assignment = |w: &str| w.split_once('=').is_some_and(|(name, _)| is_name(name));
    let (start, bare_names) = match words.first().map(String::as_str) {
        None => return false,
        Some("export") => (1, true),
        Some("readonly") => (1, true),
        Some(_) => (0, false),
    };
    if !words[start..]
        .iter()
        .all(|w| assignment(w) || (bare_names && is_name(w)))
    {
        return true;
    }
    for (n, w) in words.iter().enumerate() {
        let (name, value) = w.split_once('=').unwrap_or((w.as_str(), ""));
        // (`readonly` naming it, bare or not: the shell then refuses any
        // later assignment, which this reading would take)
        if name == var && words[0] == "readonly" {
            return true;
        }
        if name == var {
            // (only as the assignment opening the line, never `readonly`'s,
            // or as a bare name after `export` or `readonly`)
            let opening = n == start && words[0] != "readonly" && w.contains('=');
            if !opening && w.contains('=') {
                return true;
            }
            if opening {
                continue;
            }
        }
        // (in a value, only a read)
        let mut at = 0;
        while let Some(found) = value[at..].find(var) {
            let begin = at + found;
            let end = begin + var.len();
            at = end;
            let before = value[..begin].chars().next_back();
            let after = value[end..].chars().next();
            if before.is_some_and(ident) || after.is_some_and(ident) {
                continue;
            }
            let read = before == Some('$')
                || (before == Some('{') && value[..begin].ends_with("${") && after == Some('}'));
            if !read {
                return true;
            }
        }
    }
    false
}

/// What an environment file's `line` leaves open for the next, given what
/// the lines before it left open (`open`): a quote (`'` or `"`), a
/// trailing backslash (`\\`), or nothing. Under OpenRC as the shell reads
/// it (quotes anywhere, `#` at a word's start a comment); else as systemd
/// does (quotes only at a value's start, `#` or `;` lines comments)
fn env_line_leaves_open(line: &str, open: Option<char>, openrc: bool) -> Option<char> {
    // (a trailing backslash only carries its line on: to systemd, more of
    // the same unquoted value, where only a backslash counts)
    // (`#`: a systemd comment ending in a backslash, which systemd before
    // v254 carries on to the next line, and later ones do not: that line
    // is read fresh, but unclear)
    let continued = open == Some('\\');
    let mut open = open.filter(|c| *c != '\\' && *c != '#');
    let mut chars = line.chars().peekable();
    if !openrc && open.is_none() && !continued {
        let t = line.trim_start();
        if t.starts_with(['#', ';']) {
            let ending = line.chars().rev().take_while(|c| *c == '\\').count();
            return (ending % 2 == 1).then_some('#');
        }
        let (_, value) = line.split_once('=')?;
        let value = value.trim_start();
        chars = value.chars().peekable();
        if let Some(q) = value.chars().next().filter(|c| *c == '"' || *c == '\'') {
            chars.next();
            open = Some(q);
        }
    }
    let mut word_start = true;
    while let Some(c) = chars.next() {
        match open {
            Some('\'') => {
                if c == '\'' {
                    open = None;
                }
            }
            Some('"') => {
                if c == '\\' {
                    if chars.next().is_none() {
                        return Some('"');
                    }
                } else if c == '"' {
                    open = None;
                }
            }
            _ => {
                if c == '\\' {
                    if chars.next().is_none() {
                        return Some('\\');
                    }
                } else if openrc && (c == '"' || c == '\'') {
                    open = Some(c);
                } else if openrc && c == '#' && word_start {
                    return None;
                }
                // (the shell's blanks alone: another space, e.g. U+00A0,
                // is part of a word)
                word_start = matches!(c, ' ' | '\t');
                continue;
            }
        }
        word_start = false;
    }
    open
}

/// The value environment file `text` gives `var` (as `env_text_value`
/// reads it), and whether it was kept as written (outside OpenRC, a quoted
/// value followed by other text, which systemd reads otherwise)
#[cfg(test)]
fn env_text_value_as_written(text: &str, var: &str, openrc: bool) -> (Option<String>, bool) {
    let (value, as_written, _) = env_text_scan(text, var, openrc);
    (value.filter(|v| !v.is_empty()), as_written)
}

/// As `env_text_value_as_written`, with the number (from 1) of the line
/// a value kept as written comes from
fn env_text_scan(text: &str, var: &str, openrc: bool) -> (Option<String>, bool, Option<usize>) {
    let mut value = None;
    let mut as_written = false;
    let mut at = None;
    // (under OpenRC, the first line outside the plain form (see
    // openrc_line_unclear), with its number: the whole file is unclear,
    // whatever comes after it, since what it ran may, e.g., have made the
    // variable readonly)
    let mut unclear: Option<(usize, String)> = None;
    // (under OpenRC, the logical line so far, the lines a quote or a
    // backslash carries on joined, and the number of its first)
    let mut logical = String::new();
    let mut start = 0;
    // (a quote or a trailing backslash an earlier line left open, which
    // carries that value on to the lines after it)
    let mut open = None;
    for (n, line) in text.lines().enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let was_open = open;
        open = env_line_leaves_open(line, open, openrc);
        if openrc {
            if was_open.is_none() {
                logical.clear();
                start = n;
            } else {
                logical.push('\n');
            }
            logical.push_str(line);
            if open.is_some() {
                continue;
            }
            if unclear.is_none() {
                // (a value carried over several lines is plain only if it
                // is another variable's: this one's is kept as written)
                let opens_with_var = {
                    let t = logical.trim_start();
                    let t = t
                        .strip_prefix("export")
                        .filter(|rest| rest.starts_with(char::is_whitespace))
                        .map_or(t, str::trim_start);
                    t.strip_prefix(var).is_some_and(|r| r.starts_with('='))
                };
                if openrc_line_unclear(&logical, var) || (start != n && opens_with_var) {
                    unclear = Some((start + 1, logical.trim().to_string()));
                }
            }
            if start != n {
                continue;
            }
        } else if was_open.is_some() {
            // (part of another value, never an assignment: one that looks
            // like this variable's is kept as written, for the caller to
            // refuse, never guessed)
            let t = line.trim_start();
            let t = t
                .strip_prefix("export")
                .filter(|rest| rest.starts_with(char::is_whitespace))
                .map_or(t, str::trim_start);
            if t.strip_prefix(var)
                .is_some_and(|r| r.trim_start().starts_with('='))
            {
                value = Some(line.trim().to_string());
                as_written = true;
                at = Some(n + 1);
            }
            continue;
        }
        // (only the blanks the shell and systemd trim: another space, e.g.
        // U+00A0, stays, part of the value)
        let line = line.trim_matches([' ', '\t']);
        // (`export` and any blank, as a shell reads it)
        let line = line
            .strip_prefix("export")
            .filter(|rest| rest.starts_with(char::is_whitespace))
            .map_or(line, str::trim_start);
        // (blanks around `=` too, as systemd reads the file; under OpenRC,
        // where the shell reads it, `VAR =` is no assignment, and a blank
        // right after `=` ends an empty value)
        let Some(rest) = line.strip_prefix(var).and_then(|r| {
            if openrc {
                r.strip_prefix('=')
            } else {
                r.trim_start().strip_prefix('=')
            }
        }) else {
            continue;
        };
        // (another space than the shell's and systemd's blanks, e.g.
        // U+00A0, is part of a word to both, which trimming or splitting
        // here would not keep: kept as written, for the caller to refuse,
        // wherever it is, quoted or not)
        if rest
            .chars()
            .any(|c| c.is_whitespace() && !matches!(c, ' ' | '\t' | '\n' | '\r'))
        {
            value = Some(rest.trim_matches([' ', '\t', '\n', '\r']).to_string());
            as_written = true;
            at = Some(n + 1);
            continue;
        }
        // (under OpenRC a blank right after `=` ends an empty value, unless
        // a command follows: `VAR= cmd`, which may set VAR for cmd alone or,
        // e.g. `VAR= :`, for the shell too, is kept as written, for the
        // caller to refuse, never guessed)
        if openrc && rest.starts_with(char::is_whitespace) {
            let after = rest.trim_start();
            if after.is_empty() || after.starts_with('#') {
                // (set, to nothing, as a plain `VAR=` is)
                value = Some(String::new());
                as_written = false;
                at = Some(n + 1);
            } else {
                value = Some(after.to_string());
                as_written = true;
                at = Some(n + 1);
            }
            continue;
        }
        let mut rest = rest.trim();
        // A quoted value is what is between its quotes, when only blanks or
        // (under OpenRC) a blank and a comment follow them (`"x"#y` is
        // `x#y` to the shell)
        if let Some(q) = rest.chars().next().filter(|c| *c == '"' || *c == '\'') {
            if let Some(end) = rest[1..].find(q) {
                let inner = &rest[1..1 + end];
                let after = &rest[1 + end + 1..];
                if openrc {
                    // (as the shell reads it: text straight after the quote
                    // joins the value, up to a blank (`"x"#y` is `x#y`);
                    // after a blank, a comment, or else a command, which may
                    // take VAR for itself alone or, e.g. `:`, leave it set:
                    // kept as written, never guessed)
                    let (tail, more) =
                        after.split_at(after.find(char::is_whitespace).unwrap_or(after.len()));
                    let more = more.trim_start();
                    if !more.is_empty() && !more.starts_with('#') {
                        value = Some(rest.to_string());
                        as_written = true;
                        at = Some(n + 1);
                        continue;
                    }
                    // (another quote in the text joined, e.g. `"/a"'/b'`,
                    // which the shell reads as `/a/b`: kept as written, for
                    // the caller to refuse, never guessed)
                    // (likewise a double-quoted one the shell expands, e.g.
                    // `"$BASE/ca.key"`, and any shell syntax joined, as for
                    // an unquoted value, e.g. `"x";`, whose `;` ends it)
                    if (q == '"' && inner.contains(['$', '`', '\\']))
                        || tail.contains([
                            '\\', ';', '&', '|', '<', '>', '(', ')', '$', '`', '"', '\'', '*', '?',
                            '[',
                        ])
                        || tail.contains(":~")
                    {
                        value = Some(rest.to_string());
                        as_written = true;
                        at = Some(n + 1);
                        continue;
                    }
                    value = Some(format!("{inner}{tail}"));
                    as_written = false;
                    at = Some(n + 1);
                    continue;
                }
                if after.trim_start().is_empty() {
                    value = Some(inner.to_string());
                    as_written = false;
                    at = Some(n + 1);
                    continue;
                }
                // (other text after the quote: kept as written, quotes and
                // all, as the helper keeps it)
                value = Some(rest.to_string());
                as_written = true;
                at = Some(n + 1);
                continue;
            }
            // (a quote not closed on its line: the value goes on past it,
            // to the shell and systemd alike; kept as written, never read
            // as a path starting with the quote)
            value = Some(rest.to_string());
            as_written = true;
            at = Some(n + 1);
            continue;
        }
        // (under OpenRC the services source the file: a blank and `#` end
        // an unquoted value there)
        if openrc && !rest.starts_with(['"', '\'']) {
            // (the first blank, space or tab, before a `#`)
            let comment = rest
                .char_indices()
                .zip(rest.chars().skip(1))
                .find(|((_, c), next)| matches!(c, ' ' | '\t') && *next == '#');
            if let Some(((at, _), _)) = comment {
                rest = rest[..at].trim_end();
            }
            // (an escape or other shell syntax, e.g. `a\ b` or `x;`, which
            // the shell reads otherwise: kept as written, for the caller
            // to refuse, never guessed)
            if rest.contains([
                '\\', ';', '&', '|', '<', '>', '(', ')', '$', '`', '"', '\'', '*', '?', '[',
            ]) || rest.starts_with('~')
                // (as after each unquoted `:` in an assignment, where the
                // shell expands a tilde too)
                || rest.contains(":~")
            {
                value = Some(rest.to_string());
                as_written = true;
                at = Some(n + 1);
                continue;
            }
            // (`VAR=x cmd`, which may set VAR for cmd alone or, e.g. with
            // `:`, for the shell too: kept as written, never guessed)
            if rest.contains(char::is_whitespace) {
                value = Some(rest.to_string());
                as_written = true;
                at = Some(n + 1);
                continue;
            }
        }
        let unquoted = ['"', '\'']
            .iter()
            .find_map(|q| rest.strip_prefix(*q).and_then(|r| r.strip_suffix(*q)))
            .unwrap_or(rest);
        value = Some(unquoted.to_string());
        as_written = false;
        at = Some(n + 1);
    }
    // (outside OpenRC, systemd reads a backslash as an escape, which this
    // reading does not follow: kept as written, for the caller to refuse)
    if !openrc && value.as_deref().is_some_and(|v| v.contains('\\')) {
        as_written = true;
    }
    // (under OpenRC, a quote or a backslash left open at the end: the
    // shell fails on it)
    if openrc && open.is_some() && unclear.is_none() {
        unclear = Some((start + 1, logical.trim().to_string()));
    }
    if let Some((n, line)) = unclear {
        return (Some(line), true, Some(n));
    }
    (value, as_written, at)
}

/// `path` resolved where it can be: `./data` and `data`, or a link and its
/// target, are one path
fn resolve(path: &Path) -> PathBuf {
    if let Ok(real) = path.canonicalize() {
        return real;
    }
    // (one not there yet: its nearest existing ancestor resolved, the rest
    // by name, `..` included)
    let Ok(absolute) = std::path::absolute(path) else {
        return path.to_path_buf();
    };
    let mut rest = Vec::new();
    let mut at = absolute.as_path();
    while let Some(parent) = at.parent() {
        rest.push(
            at.file_name()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("..")),
        );
        if let Ok(real) = parent.canonicalize() {
            let mut out = real;
            for part in rest.iter().rev() {
                if part == Path::new("..") {
                    out.pop();
                } else {
                    out.push(part);
                }
            }
            return out;
        }
        at = parent;
    }
    absolute
}

/// Whether two directory paths name one directory, compared resolved
fn same_dir(a: &Path, b: &Path) -> bool {
    resolve(a) == resolve(b)
}

/// Whether `path` is somewhere under directory `dir`, compared resolved
/// (its parent resolved, for a file that does not exist)
fn within(path: &Path, dir: &Path) -> bool {
    let path = match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if !path.exists() => resolve(parent).join(name),
        _ => resolve(path),
    };
    path.starts_with(resolve(dir))
}

/// `path` (relative to `dir` unless absolute) as the kernel opens it: links
/// that exist followed, `..` taken from where they lead (`dir` need not
/// exist yet)
pub fn joined(path: &Path, dir: &Path) -> PathBuf {
    use std::path::Component;
    if path.is_absolute() {
        return resolve(path);
    }
    let mut at = resolve(dir);
    for component in path.components() {
        match component {
            Component::ParentDir => {
                at.pop();
            }
            Component::Normal(name) => {
                at.push(name);
                // (a link on the way is followed before any `..` after it,
                // as the kernel does)
                if let Ok(real) = at.canonicalize() {
                    at = real;
                }
            }
            _ => {}
        }
    }
    at
}

/// Whether relative `path`, joined to `dir`, leads out of it (through `..`)
fn escapes(path: &Path, dir: &Path) -> bool {
    !joined(path, dir).starts_with(resolve(dir))
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("/var/lib/corevpn")
}

/// Network settings
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkSettings {
    /// VPN subnet (e.g., "10.8.0.0/24")
    #[serde(default = "default_subnet")]
    pub subnet: String,
    /// IPv6 subnet (optional)
    #[serde(default)]
    pub subnet_v6: Option<String>,
    /// DNS servers to push to clients
    #[serde(default = "default_dns")]
    pub dns: Vec<String>,
    /// Search domains
    #[serde(default)]
    pub dns_search: Vec<String>,
    /// Routes to push to clients
    #[serde(default)]
    pub push_routes: Vec<String>,
    /// Enable redirect-gateway (full tunnel)
    #[serde(default = "default_redirect_gateway")]
    pub redirect_gateway: bool,
    /// MTU setting
    #[serde(default = "default_mtu")]
    pub mtu: u16,
}

fn default_subnet() -> String {
    "10.8.0.0/24".to_string()
}

fn default_dns() -> Vec<String> {
    vec!["1.1.1.1".to_string(), "1.0.0.1".to_string()]
}

fn default_redirect_gateway() -> bool {
    true
}

fn default_mtu() -> u16 {
    1420
}

/// Security settings
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecuritySettings {
    /// Cipher suite (chacha20-poly1305 or aes-256-gcm)
    #[serde(default = "default_cipher")]
    pub cipher: String,
    /// TLS minimum version (1.3)
    #[serde(default = "default_tls_version")]
    pub tls_min_version: String,
    /// Enable tls-auth
    #[serde(default = "default_true")]
    pub tls_auth: bool,
    /// Enable tls-crypt (stronger than tls-auth)
    #[serde(default)]
    pub tls_crypt: bool,
    /// Certificate lifetime in days
    #[serde(default = "default_cert_lifetime")]
    pub cert_lifetime_days: u32,
    /// Client certificate lifetime in days
    #[serde(default = "default_client_cert_lifetime")]
    pub client_cert_lifetime_days: u32,
    /// Renegotiation interval in seconds
    #[serde(default = "default_reneg_sec")]
    pub reneg_sec: u32,
    /// Enable perfect forward secrecy
    #[serde(default = "default_true")]
    pub pfs: bool,
    /// Revoked-clients list. Defaults to `revoked-clients.json` in the data
    /// directory; set it to storage shared by the web UI and every VPN
    /// server instance when they run separately (e.g. on Kubernetes).
    #[serde(default)]
    pub revocation_list: Option<PathBuf>,
    /// The CA's private key, which only issuing (the web UI and the
    /// `client` command) needs. Defaults to `ca.key` in the data directory;
    /// set it outside the VPN server's reach (e.g. a volume only the web UI
    /// mounts) so the server process cannot issue certificates.
    #[serde(default)]
    pub ca_key: Option<PathBuf>,
}

fn default_cipher() -> String {
    "chacha20-poly1305".to_string()
}

fn default_tls_version() -> String {
    "1.3".to_string()
}

fn default_true() -> bool {
    true
}

fn default_cert_lifetime() -> u32 {
    3650 // 10 years for CA
}

fn default_client_cert_lifetime() -> u32 {
    90 // 90 days for clients
}

fn default_reneg_sec() -> u32 {
    3600 // 1 hour
}

/// OAuth2 settings
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthSettings {
    /// Enable OAuth2 authentication
    #[serde(default)]
    pub enabled: bool,
    /// Provider type (google, microsoft, okta, generic)
    pub provider: String,
    /// Client ID
    pub client_id: String,
    /// Client secret (written to the config, which `setup` keeps private:
    /// a config saved without it could never be loaded again)
    #[serde(
        serialize_with = "serialize_secret_string",
        deserialize_with = "deserialize_secret_string"
    )]
    pub client_secret: SecretString,
    /// Issuer URL (for generic OIDC)
    #[serde(default)]
    pub issuer_url: Option<String>,
    /// Tenant ID (for Microsoft)
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Domain (for Okta)
    #[serde(default)]
    pub domain: Option<String>,
    /// Allowed email domains
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    /// Required groups (user must be in at least one)
    #[serde(default)]
    pub required_groups: Vec<String>,
    /// Port for the OAuth HTTP callback server (default: 9000)
    #[serde(default = "default_oauth_port")]
    pub oauth_port: u16,
    /// External base URL for OAuth callbacks, e.g. `https://vpn.example.com`.
    /// If set, this is used as-is for constructing redirect_uri and auth URLs.
    /// If not set, the URL is built from public_host and oauth_port with HTTPS.
    #[serde(default)]
    pub external_url: Option<String>,
    /// Maximum session lifetime in seconds before re-authentication is required (0 = unlimited)
    #[serde(default = "default_session_lifetime")]
    pub session_lifetime_sec: u64,
}

fn default_session_lifetime() -> u64 {
    86400 // 24 hours
}

fn default_oauth_port() -> u16 {
    9000
}

/// Connection logging mode
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionLogMode {
    /// No connection logging at all - ghost mode, leaves no trace
    /// This disables ALL connection tracking including memory-only tracking
    None,
    /// Memory only - connections tracked but never persisted to disk/db
    /// Useful for real-time monitoring without evidence
    #[default]
    Memory,
    /// Log connections to a file (append mode)
    File,
    /// Log connections to SQLite database
    Database,
    /// Log to both file and database
    Both,
}

/// What connection events to log
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConnectionLogEvents {
    /// Log connection attempts (before authentication)
    #[serde(default)]
    pub attempts: bool,
    /// Log successful connections
    #[serde(default = "default_true")]
    pub connects: bool,
    /// Log disconnections
    #[serde(default = "default_true")]
    pub disconnects: bool,
    /// Log authentication events (success/failure)
    #[serde(default)]
    pub auth_events: bool,
    /// Log data transfer statistics on disconnect
    #[serde(default)]
    pub transfer_stats: bool,
    /// Log IP address changes (reconnects from different IP)
    #[serde(default)]
    pub ip_changes: bool,
    /// Log key renegotiations
    #[serde(default)]
    pub renegotiations: bool,
}

/// Connection log anonymization settings
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConnectionLogAnonymization {
    /// Hash client IP addresses instead of storing them plain
    /// Uses HMAC-SHA256 with a daily rotating salt for unlinkability
    #[serde(default)]
    pub hash_client_ips: bool,
    /// Truncate client IPs to /24 (IPv4) or /48 (IPv6) for reduced precision
    #[serde(default)]
    pub truncate_client_ips: bool,
    /// Don't log usernames, only hashed identifiers
    #[serde(default)]
    pub hash_usernames: bool,
    /// Round timestamps to nearest hour to reduce precision
    #[serde(default)]
    pub round_timestamps: bool,
    /// Aggregate transfer stats into buckets instead of exact bytes
    #[serde(default)]
    pub aggregate_transfer_stats: bool,
}

/// Connection log retention settings
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionLogRetention {
    /// Days to retain connection logs (0 = forever, but not recommended)
    #[serde(default = "default_retention_days")]
    pub days: u32,
    /// Maximum log file size in MB before rotation (file mode only)
    #[serde(default = "default_max_log_size_mb")]
    pub max_file_size_mb: u32,
    /// Number of rotated log files to keep
    #[serde(default = "default_max_log_files")]
    pub max_files: u32,
    /// Automatically purge logs older than retention period
    #[serde(default = "default_true")]
    pub auto_purge: bool,
    /// Secure deletion (overwrite before delete) - slower but more secure
    #[serde(default)]
    pub secure_delete: bool,
}

fn default_retention_days() -> u32 {
    7 // 1 week default
}

fn default_max_log_size_mb() -> u32 {
    100 // 100MB
}

fn default_max_log_files() -> u32 {
    5
}

impl Default for ConnectionLogRetention {
    fn default() -> Self {
        Self {
            days: default_retention_days(),
            max_file_size_mb: default_max_log_size_mb(),
            max_files: default_max_log_files(),
            auto_purge: true,
            secure_delete: false,
        }
    }
}

/// Logging settings
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingSettings {
    /// Log level (trace, debug, info, warn, error)
    #[serde(default = "default_log_level")]
    pub level: String,
    /// Log format (json or pretty)
    #[serde(default = "default_log_format")]
    pub format: String,
    /// Log file path for application logs (none for stdout)
    #[serde(default)]
    pub file: Option<PathBuf>,

    // === Connection Logging Settings ===
    /// Connection logging mode
    /// Set to "none" for complete ghost mode - no connection logging at all
    #[serde(default)]
    pub connection_mode: ConnectionLogMode,
    /// Path for connection log file (when mode is "file" or "both")
    #[serde(default)]
    pub connection_log_file: Option<PathBuf>,
    /// Path for connection log database (when mode is "database" or "both")
    #[serde(default)]
    pub connection_log_db: Option<PathBuf>,
    /// Which events to log
    #[serde(default)]
    pub connection_events: ConnectionLogEvents,
    /// Anonymization settings for logged data
    #[serde(default)]
    pub anonymization: ConnectionLogAnonymization,
    /// Retention settings
    #[serde(default)]
    pub retention: ConnectionLogRetention,

    // Legacy field for backwards compatibility
    /// Enable connection logging (DEPRECATED: use connection_mode instead)
    #[serde(default = "default_true")]
    #[deprecated(note = "Use connection_mode instead")]
    pub log_connections: bool,
}

impl Default for LoggingSettings {
    fn default() -> Self {
        #[allow(deprecated)]
        Self {
            level: default_log_level(),
            format: default_log_format(),
            file: None,
            connection_mode: ConnectionLogMode::default(),
            connection_log_file: None,
            connection_log_db: None,
            connection_events: ConnectionLogEvents::default(),
            anonymization: ConnectionLogAnonymization::default(),
            retention: ConnectionLogRetention::default(),
            log_connections: true,
        }
    }
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_log_format() -> String {
    "pretty".to_string()
}

/// Admin API settings
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminSettings {
    /// Enable admin API
    #[serde(default)]
    pub enabled: bool,
    /// Listen address for admin API
    #[serde(default = "default_admin_addr")]
    pub listen_addr: SocketAddr,
    /// API key (auto-generated if not set)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_optional_secret_string",
        deserialize_with = "deserialize_optional_secret_string"
    )]
    pub api_key: Option<SecretString>,
    /// Allowed IP addresses
    #[serde(default)]
    pub allowed_ips: Vec<String>,
}

fn default_admin_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8443)
}

impl Default for AdminSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: default_admin_addr(),
            api_key: None,
            allowed_ips: vec!["127.0.0.1".to_string()],
        }
    }
}

/// Audit logging settings for SIEM and cloud services
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditSettings {
    /// Enable audit logging
    #[serde(default)]
    pub enabled: bool,

    /// Event buffer size
    #[serde(default = "default_audit_buffer")]
    pub buffer_size: usize,

    /// Include source IP in audit events
    #[serde(default = "default_true")]
    pub include_source_ip: bool,

    /// Include user identity in audit events
    #[serde(default = "default_true")]
    pub include_user_identity: bool,

    /// Hash sensitive fields for privacy
    #[serde(default)]
    pub hash_sensitive_fields: bool,

    /// Audit sinks configuration (inline TOML)
    #[serde(default)]
    pub sinks: Vec<AuditSinkConfig>,
}

fn default_audit_buffer() -> usize {
    10000
}

impl Default for AuditSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            buffer_size: 10000,
            include_source_ip: true,
            include_user_identity: true,
            hash_sensitive_fields: false,
            sinks: Vec::new(),
        }
    }
}

/// Configuration for a single audit sink
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuditSinkConfig {
    /// AWS CloudWatch Logs
    AwsCloudwatch {
        /// AWS region (e.g. `us-east-1`)
        region: String,
        /// CloudWatch log group name
        log_group: String,
        /// CloudWatch log stream name
        #[serde(default = "default_cloudwatch_stream")]
        log_stream: String,
        /// Optional named AWS credentials profile
        #[serde(default)]
        profile: Option<String>,
        /// Optional IAM role ARN to assume
        #[serde(default)]
        role_arn: Option<String>,
    },

    /// AWS S3 bucket
    AwsS3 {
        /// AWS region (e.g. `us-east-1`)
        region: String,
        /// Target S3 bucket name
        bucket: String,
        /// Key prefix for stored audit objects
        #[serde(default = "default_s3_prefix")]
        prefix: String,
        /// Optional named AWS credentials profile
        #[serde(default)]
        profile: Option<String>,
    },

    /// AWS Security Hub
    AwsSecurityHub {
        /// AWS region (e.g. `us-east-1`)
        region: String,
        /// AWS account ID owning the findings
        account_id: String,
        /// Optional named AWS credentials profile
        #[serde(default)]
        profile: Option<String>,
    },

    /// AWS EventBridge
    AwsEventBridge {
        /// AWS region (e.g. `us-east-1`)
        region: String,
        /// Target EventBridge event bus name
        #[serde(default = "default_event_bus")]
        event_bus: String,
        /// Optional named AWS credentials profile
        #[serde(default)]
        profile: Option<String>,
    },

    /// Azure Monitor / Log Analytics
    AzureMonitor {
        /// Log Analytics workspace ID
        workspace_id: String,
        /// Workspace shared key used for the signed request
        shared_key: String,
        /// Custom log type / table name
        #[serde(default = "default_azure_log_type")]
        log_type: String,
    },

    /// Azure Event Hub
    AzureEventHub {
        /// Event Hubs namespace
        namespace: String,
        /// Target event hub name
        event_hub: String,
        /// Shared access policy name
        policy_name: String,
        /// Shared access policy key
        policy_key: String,
    },

    /// Azure Sentinel (via Log Analytics)
    AzureSentinel {
        /// Log Analytics workspace ID
        workspace_id: String,
        /// Workspace shared key used for the signed request
        shared_key: String,
        /// Custom log type / table name
        #[serde(default = "default_sentinel_log_type")]
        log_type: String,
    },

    /// Oracle Cloud Logging
    OracleLogging {
        /// OCI region identifier
        region: String,
        /// Target OCID of the log
        log_id: String,
        /// Tenancy OCID
        tenancy_id: String,
        /// User OCID
        user_id: String,
        /// API signing key fingerprint
        fingerprint: String,
        /// PEM-encoded API signing private key
        private_key: String,
    },

    /// Oracle Cloud Streaming
    OracleStreaming {
        /// OCI region identifier
        region: String,
        /// Target stream OCID
        stream_id: String,
        /// Tenancy OCID
        tenancy_id: String,
        /// User OCID
        user_id: String,
        /// API signing key fingerprint
        fingerprint: String,
        /// PEM-encoded API signing private key
        private_key: String,
    },

    /// Elasticsearch
    Elasticsearch {
        /// One or more Elasticsearch endpoint URLs
        urls: Vec<String>,
        /// Destination index name
        #[serde(default = "default_es_index")]
        index: String,
        /// Optional basic-auth username
        #[serde(default)]
        username: Option<String>,
        /// Optional basic-auth password
        #[serde(default)]
        password: Option<String>,
        /// Optional API key (alternative to username/password)
        #[serde(default)]
        api_key: Option<String>,
    },

    /// Splunk HEC
    Splunk {
        /// HTTP Event Collector endpoint URL
        url: String,
        /// HEC authentication token
        token: String,
        /// Event sourcetype
        #[serde(default = "default_splunk_sourcetype")]
        sourcetype: String,
        /// Optional target index
        #[serde(default)]
        index: Option<String>,
    },

    /// Kafka
    Kafka {
        /// Bootstrap broker addresses
        brokers: Vec<String>,
        /// Destination topic
        topic: String,
        /// Optional SASL username
        #[serde(default)]
        sasl_username: Option<String>,
        /// Optional SASL password
        #[serde(default)]
        sasl_password: Option<String>,
    },

    /// Syslog (TCP/UDP/TLS)
    Syslog {
        /// Destination host or IP address
        address: String,
        /// Destination port
        #[serde(default = "default_syslog_port")]
        port: u16,
        /// Transport protocol (`tcp`, `udp`, or `tls`)
        #[serde(default = "default_syslog_protocol")]
        protocol: String,
        /// Emit events in ArcSight CEF format
        #[serde(default)]
        use_cef: bool,
        /// Emit events in IBM LEEF format
        #[serde(default)]
        use_leef: bool,
    },

    /// HTTP Webhook
    Webhook {
        /// Target webhook URL
        url: String,
        /// Additional HTTP headers to send
        #[serde(default)]
        headers: std::collections::HashMap<String, String>,
        /// Optional bearer token for `Authorization`
        #[serde(default)]
        bearer_token: Option<String>,
        /// Optional header name for an API key
        #[serde(default)]
        api_key_header: Option<String>,
        /// Optional API key value
        #[serde(default)]
        api_key_value: Option<String>,
    },

    /// Local file
    File {
        /// Output file path
        path: String,
        /// Serialization format (e.g. `json`)
        #[serde(default = "default_audit_format")]
        format: String,
        /// Maximum file size before rotation, in megabytes
        #[serde(default = "default_max_size")]
        max_size_mb: u64,
        /// Maximum number of rotated files to retain
        #[serde(default = "default_max_files")]
        max_files: u32,
    },
}

fn default_cloudwatch_stream() -> String {
    "corevpn-audit-{date}".to_string()
}
fn default_s3_prefix() -> String {
    "audit-logs/{date}/{hour}/".to_string()
}
fn default_event_bus() -> String {
    "default".to_string()
}
fn default_azure_log_type() -> String {
    "CoreVPNAudit".to_string()
}
fn default_sentinel_log_type() -> String {
    "CoreVPNSecurity".to_string()
}
fn default_es_index() -> String {
    "corevpn-audit-{date}".to_string()
}
fn default_splunk_sourcetype() -> String {
    "corevpn:audit".to_string()
}
fn default_syslog_port() -> u16 {
    514
}
fn default_syslog_protocol() -> String {
    "udp".to_string()
}
fn default_audit_format() -> String {
    "json".to_string()
}
fn default_max_size() -> u64 {
    100
}
fn default_max_files() -> u32 {
    10
}

impl ServerConfig {
    /// Create a default configuration
    pub fn default_config(public_host: &str) -> Self {
        Self {
            server: ServerSettings {
                listen_addr: default_listen_addr(),
                tcp_listen_addr: None,
                public_host: public_host.to_string(),
                protocol: default_protocol(),
                max_clients: default_max_clients(),
                data_dir: default_data_dir(),
                idle_timeout_sec: default_idle_timeout(),
                web_ui_salt: None,
            },
            network: NetworkSettings {
                subnet: default_subnet(),
                subnet_v6: None,
                dns: default_dns(),
                dns_search: vec![],
                push_routes: vec![],
                redirect_gateway: default_redirect_gateway(),
                mtu: default_mtu(),
            },
            security: SecuritySettings {
                cipher: default_cipher(),
                tls_min_version: default_tls_version(),
                tls_auth: true,
                tls_crypt: false,
                cert_lifetime_days: default_cert_lifetime(),
                client_cert_lifetime_days: default_client_cert_lifetime(),
                reneg_sec: default_reneg_sec(),
                pfs: true,
                revocation_list: None,
                ca_key: None,
            },
            oauth: None,
            logging: LoggingSettings::default(),
            admin: AdminSettings::default(),
            audit: AuditSettings::default(),
        }
    }

    /// Load from TOML file
    ///
    /// `COREVPN_REVOCATION_LIST`, if set, overrides `security.revocation_list`
    /// (lets a deployment point every instance at shared storage without
    /// editing the config file), and `COREVPN_CA_KEY` overrides
    /// `security.ca_key`.
    pub fn load(path: &Path) -> Result<Self> {
        let mut config = Self::load_as_written(path)?;
        config.apply_revocation_list_override(std::env::var_os("COREVPN_REVOCATION_LIST"));
        config.apply_ca_key_override(std::env::var_os("COREVPN_CA_KEY"));
        config.validate()?;
        Ok(config)
    }

    /// Load from TOML file as written, this process's environment left out
    /// (see [`Self::load`])
    pub fn load_as_written(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&content)?)
    }

    /// Apply a `COREVPN_REVOCATION_LIST` value (ignored if unset or empty)
    pub fn apply_revocation_list_override(&mut self, value: Option<std::ffi::OsString>) {
        if let Some(list) = value.filter(|v| !v.is_empty()) {
            self.security.revocation_list = Some(PathBuf::from(list));
        }
    }

    /// Apply a `COREVPN_CA_KEY` value (ignored if unset or empty)
    pub fn apply_ca_key_override(&mut self, value: Option<std::ffi::OsString>) {
        if let Some(key) = value.filter(|v| !v.is_empty()) {
            self.security.ca_key = Some(PathBuf::from(key));
        }
    }

    /// The config as `save` writes it
    pub fn to_toml(&self) -> Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Whether the config holds a secret: the OAuth client secret, the
    /// admin API key, or an audit sink (whose credentials it may hold)
    pub fn holds_secrets(&self) -> bool {
        self.oauth.is_some() || self.admin.api_key.is_some() || !self.audit.sinks.is_empty()
    }

    /// Save to TOML file: written beside it (beside the file a link leads
    /// to) as `write_staged` writes it, with the corevpn group if there is
    /// one, then renamed over it. A caller not permitted to (e.g. one who
    /// may write the file but not its directory, or not give a new file the
    /// old one's owner) rewrites it in place, which keeps its owner, group
    /// and mode, unless that would leave a secret readable by others than
    /// the services (by all, or by another group than theirs or root's).
    pub fn save(&self, path: &Path) -> Result<()> {
        // (a link to nothing yet, e.g. one configuration management owns:
        // refused, never replaced by a file of its own, the target left
        // unwritten)
        if path.is_symlink() && !path.exists() {
            return Err(crate::ConfigError::ValidationError(format!(
                "{} is a link to {}, which does not exist: create it first (or \
                 remove the link), then save again",
                path.display(),
                std::fs::read_link(path).unwrap_or_default().display()
            )));
        }
        let path = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        // (a name of its own: another save at the same time never removes
        // or renames it)
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        name.push(format!(".corevpn-tmp.{}.{nonce}", std::process::id()));
        let temp = path.with_file_name(name);
        let written = self
            .write_staged(&path, &temp, group_named("corevpn"))
            .and_then(|()| Ok(std::fs::rename(&temp, &path)?));
        let Err(e) = written else {
            sync_parent_dir(&path);
            return Ok(());
        };
        let _ = std::fs::remove_file(&temp);
        // (a directory this user cannot write, or a config bind-mounted on
        // its own, e.g. into a container, which no rename can replace)
        let denied = matches!(
            &e,
            crate::ConfigError::IoError(io) if io.kind() == std::io::ErrorKind::PermissionDenied
                || matches!(io.raw_os_error(), Some(libc::EBUSY | libc::EXDEV))
        );
        if !denied || !path.is_file() {
            return Err(e);
        }
        #[cfg(unix)]
        {
            if self.secret_readable_by_others(&path)? {
                return Err(crate::ConfigError::ValidationError(format!(
                    "{} cannot be replaced ({e}), and rewriting it in place would \
                     leave the config's secret readable by others than the services: \
                     make it readable only by them first (e.g. `chgrp corevpn` and `chmod \
                     0640`), then save again",
                    path.display()
                )));
            }
        }
        use std::io::Write;
        // (wiped once written: it may hold the OAuth secret or API key)
        let text = zeroize::Zeroizing::new(self.to_toml()?);
        // (the old text first, written back if the rewrite fails, e.g. on a
        // full disk; the new text is written padded with blank lines to the
        // old one's length, and synced, before the file is cut to it: a
        // process killed after the write leaves the whole new config, never
        // the new text with the old one's tail. Not atomic: one killed (or
        // a power loss) during the write itself can leave a mix, as any
        // rewrite in place can; only a rename, which this user may not do
        // here, is atomic)
        // (read from the handle written, never through a second open that a
        // link or file put there since could redirect)
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
        }
        let mut file = options.open(&path)?;
        if !file.metadata()?.is_file() {
            return Err(crate::ConfigError::ValidationError(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        let old = {
            let len = file.metadata()?.len();
            let old = crate::generator::read_secret_bytes(
                file.try_clone()?,
                &path,
                len.saturating_add(1 << 20),
            )?;
            std::io::Seek::rewind(&mut file)?;
            old
        };
        // (padded in bounded chunks: never a second buffer the size of the
        // old text, which is kept only to be written back)
        let rewritten = file
            .write_all(text.as_bytes())
            .and_then(|()| {
                crate::generator::write_padding(
                    &mut file,
                    (old.len() as u64).saturating_sub(text.len() as u64),
                )
            })
            .and_then(|()| file.sync_all())
            .and_then(|()| file.set_len(text.len() as u64))
            .and_then(|()| file.sync_all());
        if let Err(e) = rewritten {
            let restored = std::io::Seek::rewind(&mut file)
                .and_then(|()| file.write_all(&old))
                .and_then(|()| file.set_len(old.len() as u64))
                .and_then(|()| file.sync_all());
            if let Err(r) = restored {
                return Err(std::io::Error::other(format!(
                    "{e}; restoring {}'s old text also failed: {r}",
                    path.display()
                ))
                .into());
            }
            return Err(e.into());
        }
        Ok(())
    }

    /// Whether the config holds a secret that `path`, rewritten in place,
    /// would leave readable by others than the services: by all, or by a
    /// group other than theirs (`corevpn`) or root's (a rename would give
    /// it the services' group, as `write_staged` does; in place it keeps
    /// its own)
    #[cfg(unix)]
    fn secret_readable_by_others(&self, path: &Path) -> Result<bool> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(path)?;
        Ok(self.holds_secrets() && mode_exposes(m.mode(), m.gid(), group_named("corevpn")))
    }

    /// Refuses, before anything else changes, a save to `path` that only a
    /// rewrite in place can make (a config mounted on its own, e.g. into a
    /// container, which no rename replaces) and that [`save`](Self::save)
    /// would refuse there: a secret left readable by others, or a file this
    /// user cannot write
    pub fn check_saves_in_place(&self, path: &Path) -> Result<()> {
        if !path.is_file() || !is_mount_point(path) {
            return Ok(());
        }
        #[cfg(unix)]
        {
            if self.secret_readable_by_others(path)? {
                return Err(crate::ConfigError::ValidationError(format!(
                    "{} is mounted on its own, so it is rewritten in place, which \
                     would leave the config's secret readable by others than the \
                     services: make it readable only by them first (e.g. `chgrp corevpn` and \
                     `chmod 0640`)",
                    path.display()
                )));
            }
        }
        std::fs::OpenOptions::new().write(true).open(path)?;
        Ok(())
    }

    /// Writes the config to `staged` (a leftover there is removed first),
    /// private while written, then with the owner, group and mode of the
    /// config at `existing`: a new one gets 0640 with `group`, or without
    /// one 0644 (0600 if it holds a secret). A config holding a secret is
    /// never left readable by all: one the services read as others (e.g.
    /// root:root 0644) moves to `group` instead.
    pub fn write_staged(&self, existing: &Path, staged: &Path, group: Option<u32>) -> Result<()> {
        let written = self.write_staged_unguarded(existing, staged, group);
        // (a part-written or refused copy never stays: it may hold a
        // secret, and setup takes one left as an interrupted run's)
        if written.is_err() {
            let _ = std::fs::remove_file(staged);
        }
        written
    }

    fn write_staged_unguarded(
        &self,
        existing: &Path,
        staged: &Path,
        group: Option<u32>,
    ) -> Result<()> {
        use std::io::Write;
        // (wiped once written: it may hold the OAuth secret or API key)
        let text = zeroize::Zeroizing::new(self.to_toml()?);
        // (one made afresh gets the mode below, which reopening an
        // existing file would not)
        match std::fs::remove_file(staged) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options.open(staged)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let secret = self.holds_secrets();
            let (uid, mut gid, mut mode) = match std::fs::metadata(existing) {
                Ok(old) => (Some(old.uid()), Some(old.gid()), old.mode() & 0o7777),
                Err(_) => match group {
                    Some(group) => (None, Some(group), 0o640),
                    None if secret => (None, None, 0o600),
                    None => (None, None, 0o644),
                },
            };
            let old_gid = gid;
            if secret && mode & 0o007 != 0 {
                if mode & 0o004 != 0 {
                    // (the services read it as others: with no corevpn group
                    // to give them, neither left readable by all nor taken
                    // from them silently)
                    let Some(group) = group else {
                        let _ = std::fs::remove_file(staged);
                        return Err(crate::ConfigError::ValidationError(format!(
                            "{} is readable by all, and the config now holds a secret \
                             (e.g. the OAuth client secret): with no corevpn group to \
                             give the services, make it readable by their group only \
                             (e.g. chgrp <group> {0}; chmod 0640 {0}) and save again",
                            existing.display()
                        )));
                    };
                    gid = Some(group);
                    mode |= 0o040;
                }
                mode &= !0o007;
            }
            // (not permitted unless root: a new config stays the caller's;
            // a move to the services' group that is not permitted is
            // refused, as the services read it as others and would lose it;
            // one that would lose the old one's owner or group is refused)
            if std::os::unix::fs::fchown(&file, uid, gid).is_err() && gid != old_gid {
                drop(file);
                let _ = std::fs::remove_file(staged);
                return Err(crate::ConfigError::ValidationError(format!(
                    "{} is readable by all, and the config now holds a secret (e.g. the \
                     OAuth client secret): it moves to the corevpn group, which this \
                     user cannot give it. Save it as root, or make it readable by the \
                     services' group only (chgrp corevpn {0}; chmod 0640 {0}) first",
                    existing.display()
                )));
            }
            let now = file.metadata()?;
            // (a new config the services' group could not be given, e.g. by
            // a user outside it: readable by all if it holds no secret, as
            // with no such group; refused if it does)
            if uid.is_none() && gid.is_some_and(|g| g != now.gid()) {
                if secret {
                    return Err(crate::ConfigError::ValidationError(format!(
                        "{} would hold a secret, and this user cannot give it the \
                         corevpn group the services read it as: save it as root",
                        existing.display()
                    )));
                }
                mode = 0o644;
            }
            if uid.is_some_and(|u| u != now.uid())
                || (uid.is_some() && gid.is_some_and(|g| g != now.gid()))
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "cannot give {} the owner and group of {}",
                        staged.display(),
                        existing.display()
                    ),
                )
                .into());
            }
            file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        #[cfg(not(unix))]
        let _ = (existing, group);
        Ok(())
    }

    /// Validate hostname or IP address
    fn validate_hostname_or_ip(host: &str) -> Result<()> {
        // Try parsing as IP address first
        if host.parse::<IpAddr>().is_ok() {
            return Ok(());
        }

        // Validate as hostname
        // Basic hostname validation: must not be empty, reasonable length, valid characters
        if host.is_empty() {
            return Err(ConfigError::ValidationError(
                "Hostname cannot be empty".into(),
            ));
        }

        if host.len() > 253 {
            return Err(ConfigError::ValidationError(
                "Hostname exceeds maximum length (253 characters)".into(),
            ));
        }

        // Check for valid hostname characters (letters, digits, hyphens, dots)
        // Must start and end with alphanumeric
        if !host
            .chars()
            .all(|c| c.is_alphanumeric() || c == '-' || c == '.')
        {
            return Err(ConfigError::ValidationError(
                "Hostname contains invalid characters".into(),
            ));
        }

        if host.starts_with('.') || host.ends_with('.') {
            return Err(ConfigError::ValidationError(
                "Hostname cannot start or end with a dot".into(),
            ));
        }

        if host.starts_with('-') || host.ends_with('-') {
            return Err(ConfigError::ValidationError(
                "Hostname cannot start or end with a hyphen".into(),
            ));
        }

        // Check for consecutive dots
        if host.contains("..") {
            return Err(ConfigError::ValidationError(
                "Hostname cannot contain consecutive dots".into(),
            ));
        }

        // Each label (between dots) must be 1-63 characters
        for label in host.split('.') {
            if label.is_empty() {
                return Err(ConfigError::ValidationError(
                    "Hostname labels cannot be empty".into(),
                ));
            }
            if label.len() > 63 {
                return Err(ConfigError::ValidationError(format!(
                    "Hostname label '{}' exceeds maximum length (63 characters)",
                    label
                )));
            }
        }

        Ok(())
    }

    /// Validate configuration
    pub fn validate(&self) -> Result<()> {
        if self.server.public_host.is_empty() {
            return Err(ConfigError::MissingField("server.public_host".into()));
        }

        // Validate hostname or IP address
        Self::validate_hostname_or_ip(&self.server.public_host)?;

        // Data channel: 256-bit AEADs only (post-quantum strength)
        if !matches!(
            self.security.cipher.to_lowercase().as_str(),
            "chacha20-poly1305" | "aes-256-gcm"
        ) {
            return Err(ConfigError::ValidationError(format!(
                "security.cipher must be chacha20-poly1305 or aes-256-gcm, got '{}'",
                self.security.cipher
            )));
        }

        // Validate subnet
        self.network
            .subnet
            .parse::<Ipv4Net>()
            .map_err(|e| ConfigError::ValidationError(format!("invalid subnet: {}", e)))?;

        // Validate IPv6 subnet if provided
        if let Some(ref subnet_v6) = self.network.subnet_v6 {
            subnet_v6
                .parse::<ipnet::Ipv6Net>()
                .map_err(|e| ConfigError::ValidationError(format!("invalid IPv6 subnet: {}", e)))?;
        }

        // Validate DNS servers
        for (idx, dns) in self.network.dns.iter().enumerate() {
            dns.parse::<IpAddr>().map_err(|e| {
                ConfigError::ValidationError(format!(
                    "invalid DNS server #{} '{}': {}",
                    idx + 1,
                    dns,
                    e
                ))
            })?;
        }

        // Validate DNS search domains
        for (idx, domain) in self.network.dns_search.iter().enumerate() {
            if domain.is_empty() {
                return Err(ConfigError::ValidationError(format!(
                    "DNS search domain #{} cannot be empty",
                    idx + 1
                )));
            }
            // Basic domain validation
            if domain.len() > 253 {
                return Err(ConfigError::ValidationError(format!(
                    "DNS search domain #{} exceeds maximum length (253 characters)",
                    idx + 1
                )));
            }
        }

        // Validate push routes
        for (idx, route) in self.network.push_routes.iter().enumerate() {
            let is_valid_ipv4 = route.parse::<Ipv4Net>().is_ok();
            let is_valid_ipv6 = route.parse::<Ipv6Net>().is_ok();
            if !is_valid_ipv4 && !is_valid_ipv6 {
                return Err(ConfigError::ValidationError(format!(
                    "invalid push route #{} '{}': must be valid IPv4 or IPv6 network",
                    idx + 1,
                    route
                )));
            }
        }

        // Validate OAuth if enabled
        if let Some(oauth) = &self.oauth {
            if oauth.enabled {
                if oauth.client_id.is_empty() {
                    return Err(ConfigError::MissingField("oauth.client_id".into()));
                }
                if oauth.client_secret.expose_secret().is_empty() {
                    return Err(ConfigError::MissingField("oauth.client_secret".into()));
                }
            }
        }

        // Validate port ranges
        if self.server.listen_addr.port() == 0 {
            return Err(ConfigError::ValidationError(
                "Server listen port cannot be 0".into(),
            ));
        }
        if let Some(tcp_addr) = &self.server.tcp_listen_addr {
            if tcp_addr.port() == 0 {
                return Err(ConfigError::ValidationError(
                    "TCP listen port cannot be 0".into(),
                ));
            }
        }
        if self.admin.listen_addr.port() == 0 {
            return Err(ConfigError::ValidationError(
                "Admin API listen port cannot be 0".into(),
            ));
        }

        // Validate max_clients is reasonable
        if self.server.max_clients == 0 {
            return Err(ConfigError::ValidationError(
                "max_clients must be greater than 0".into(),
            ));
        }
        if self.server.max_clients > 100000 {
            return Err(ConfigError::ValidationError(
                "max_clients exceeds maximum allowed value (100000)".into(),
            ));
        }

        // Validate certificate lifetimes
        if self.security.cert_lifetime_days == 0 {
            return Err(ConfigError::ValidationError(
                "cert_lifetime_days must be greater than 0".into(),
            ));
        }
        if self.security.client_cert_lifetime_days == 0 {
            return Err(ConfigError::ValidationError(
                "client_cert_lifetime_days must be greater than 0".into(),
            ));
        }
        if self.security.client_cert_lifetime_days > self.security.cert_lifetime_days {
            return Err(ConfigError::ValidationError(
                "client_cert_lifetime_days cannot exceed cert_lifetime_days".into(),
            ));
        }

        // Validate renegotiation interval
        if self.security.reneg_sec == 0 {
            return Err(ConfigError::ValidationError(
                "reneg_sec must be greater than 0".into(),
            ));
        }

        // Validate MTU
        if self.network.mtu < 68 || self.network.mtu > 1500 {
            return Err(ConfigError::ValidationError(
                "MTU must be between 68 and 1500".into(),
            ));
        }

        Ok(())
    }

    /// Get the data directory path
    pub fn data_dir(&self) -> &Path {
        &self.server.data_dir
    }

    /// Get CA certificate path
    pub fn ca_cert_path(&self) -> PathBuf {
        self.server.data_dir.join("ca.crt")
    }

    /// Get CA key path (`security.ca_key`; relative to the data directory)
    pub fn ca_key_path(&self) -> PathBuf {
        match &self.security.ca_key {
            // (an empty value, e.g. from a template, means the default)
            Some(path) if !path.as_os_str().is_empty() => self.server.data_dir.join(path),
            _ => self.server.data_dir.join("ca.key"),
        }
    }

    /// Get the revoked-clients list path. A relative `revocation_list` is
    /// resolved against the data directory, so the server, the CLI and the
    /// web UI agree on the file whatever their working directories.
    pub fn revocation_list_path(&self) -> PathBuf {
        match &self.security.revocation_list {
            // (an empty value, e.g. from a template, means the default)
            Some(path) if !path.as_os_str().is_empty() => self.server.data_dir.join(path), // join keeps absolute paths
            _ => self.server.data_dir.join("revoked-clients.json"),
        }
    }

    /// Get server certificate path
    pub fn server_cert_path(&self) -> PathBuf {
        self.server.data_dir.join("server.crt")
    }

    /// Get server key path
    pub fn server_key_path(&self) -> PathBuf {
        self.server.data_dir.join("server.key")
    }

    /// Get tls-auth key path
    pub fn ta_key_path(&self) -> PathBuf {
        self.server.data_dir.join("ta.key")
    }

    /// The tls-auth key to put in client configs: only while the server
    /// uses tls-auth (`security.tls_auth`). A client wrapping its packets
    /// in tls-auth cannot talk to a server that does not.
    /// A missing key is `None`, as for the server, which then runs without
    /// tls-auth (both read the same file: one data directory, or in
    /// Kubernetes one Secret); one that exists but cannot be read (e.g. not
    /// readable by the web UI's user) is an error, so no config is issued
    /// that its client could not connect with.
    ///
    /// The VPN server can write the data directory, and the web UI that
    /// calls this can read the CA key, so the file is trusted for nothing
    /// but a static key: it is opened without blocking (a FIFO cannot hang
    /// it), must be a regular file (after links, as Kubernetes Secret files
    /// are), must parse as an OpenVPN static key, and only that key,
    /// re-formatted, is returned: a link to any other file (e.g. the CA key)
    /// cannot carry its contents into a client config.
    ///
    /// Once a key was read here, none later (missing, empty, unusable) is
    /// an error, not `None`: the running server still uses the key it read
    /// as it started, so a config without tls-auth could not connect. So
    /// after turning tls-auth off by removing ta.key (rather than with
    /// `security.tls_auth = false`), restart the web UI after the server.
    pub fn client_ta_key(&self) -> std::io::Result<Option<String>> {
        // (read before taking the lock: a slow read, e.g. on NFS, never
        // holds up every other download. A read while ta.key is being
        // replaced, before any request has read a key, may find none and
        // issue without tls-auth, as the server, started meanwhile, would
        // run; once one was read, none is an error below)
        self.client_ta_key_from(self.client_ta_key_now()?)
    }

    /// As [`client_ta_key`](Self::client_ta_key), given what this request
    /// read first: one refused against what another request recorded
    /// meanwhile, which may have read the file after this one did, is read
    /// once more, so a stale read is never an error
    fn client_ta_key_from(&self, key: Option<String>) -> std::io::Result<Option<String>> {
        match self.record_ta_key(key) {
            Err(_) => self.record_ta_key(self.client_ta_key_now()?),
            recorded => recorded,
        }
    }

    /// Records `key`, as this request read it, against the keys read
    /// earlier (see [`client_ta_key`](Self::client_ta_key))
    fn record_ta_key(&self, key: Option<String>) -> std::io::Result<Option<String>> {
        let path = self.ta_key_path();
        let mut seen = ta_keys_seen().lock().unwrap_or_else(|e| e.into_inner());
        if let Some(key) = &key {
            use sha2::Digest as _;
            let digest: [u8; 32] = sha2::Sha256::digest(key.as_bytes()).into();
            match seen.get(&path) {
                // (another key than the one read earlier, e.g. setup run
                // again: the running server still uses the one it started
                // with, so its clients could not connect with this one)
                Some(Some((earlier, _))) if *earlier != digest => {
                    return Err(std::io::Error::other(TlsAuthKeyChanged(format!(
                        "{} holds another tls-auth key than it did earlier: the running \
                         VPN server still uses the key it started with, so no config is \
                         issued with this one. Restart the VPN server and then the web UI",
                        path.display()
                    ))));
                }
                // (a key that appeared after this process issued without
                // one: a VPN server started meanwhile runs without it until
                // restarted, and its clients' configs carry it; said on
                // every issue, as this cannot tell whether the server was
                // restarted since: restarting the web UI ends it)
                // (kept with the key, so a later change or removal is
                // still refused, as for one read first)
                Some(None) | Some(Some((_, true))) => {
                    tracing::warn!(
                        "{} appeared after the web UI issued configs without a tls-auth \
                         key: configs now carry it, so restart a VPN server started \
                         without it (then the web UI, to end this warning)",
                        path.display()
                    );
                    seen.insert(path, Some((digest, true)));
                    return Ok(Some(key.clone()));
                }
                _ => {}
            }
            seen.insert(path, Some((digest, false)));
        } else if self.security.tls_auth && !seen.contains_key(&path) {
            seen.insert(path, None);
        } else if self.security.tls_auth && matches!(seen.get(&path), Some(None)) {
            // (still none, as found first)
        } else if self.security.tls_auth {
            return Err(std::io::Error::other(TlsAuthKeyChanged(format!(
                "{} was a tls-auth key earlier and is none now: the running VPN \
                 server still uses the key it started with, so no config is issued \
                 without it. Put the key back, or restart the VPN server and then \
                 the web UI",
                path.display()
            ))));
        }
        Ok(key)
    }

    /// The tls-auth key for client configs as [`client_ta_key`](Self::client_ta_key)
    /// reads it, without recording what it found (e.g. for a check at
    /// startup, before any config is issued)
    pub fn client_ta_key_now(&self) -> std::io::Result<Option<String>> {
        if !self.security.tls_auth {
            return Ok(None);
        }
        let path = self.ta_key_path();
        let text = match crate::generator::read_regular_file(&path, crate::TA_KEY_LIMIT) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            // (not a regular file, not text, too large: an error, as the
            // server refuses to start on it)
            Err(e) => return Err(e),
        };
        // Empty (e.g. an empty Secret value): the server, reading the same
        // file, runs without tls-auth, so its clients must too
        if text.trim().is_empty() {
            tracing::debug!(
                "{}: empty; issuing without tls-auth, as the server runs",
                path.display()
            );
            return Ok(None);
        }
        // Anything else that is not a whole static key is an error, as the
        // server refuses to start on it: never dropped silently
        let key = corevpn_crypto::cert::parse_static_key(&text).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{}: {e}", path.display()),
            )
        })?;
        Ok(Some(corevpn_crypto::cert::format_static_key(&key)))
    }

    /// The replaced config's `security.revocation_list`, for a new PKI in
    /// `data_dir` (see [`Self::ca_key_for_new_pki`]): kept if it is relative
    /// or that config is for `data_dir` (e.g. the packaged
    /// /var/lib/corevpn-revocation, which the web UI's user can write);
    /// `None` (the default, in `data_dir`) if it was in the old data
    /// directory. A list kept apart for another data directory (there yet or
    /// not) is an error:
    /// the caller must say where the new one goes (`COREVPN_REVOCATION_LIST`),
    /// so it neither silently shares that list nor lands where the web UI
    /// cannot write.
    pub fn revocation_list_for_new_pki(
        path: &Path,
        data_dir: &Path,
    ) -> std::result::Result<Option<PathBuf>, String> {
        // (no config counts as none; one that cannot be read may name a
        // place: an error)
        let content = match std::fs::read_to_string(path) {
            Ok(content) => content,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(format!(
                    "Cannot read {}, which may say where the CA key or revocation list \
                     goes: run setup as a user that can (e.g. root)",
                    path.display()
                ) + &format!(" ({e})"));
            }
        };
        // (one with nothing but comments, which parses as an empty table,
        // is no config)
        if is_blank_config(&content) {
            return Ok(None);
        }
        let value = match toml::from_str::<toml::Value>(&content) {
            Ok(value) => value,
            // (any other may
            // name a place, which a typo elsewhere must not hide)
            Err(e) => {
                return Err(format!(
                    "{} is not valid TOML ({e}), and may say where the CA key or \
                     revocation list goes: fix it, then run setup again",
                    path.display()
                ));
            }
        };
        let Some(list) = value
            .get("security")
            .and_then(|s| s.get("revocation_list"))
            .and_then(|k| k.as_str())
            .filter(|k| !k.is_empty())
            .map(PathBuf::from)
        else {
            return Ok(None);
        };
        let configured_dir = value
            .get("server")
            .and_then(|s| s.get("data_dir"))
            .and_then(|d| d.as_str())
            // (a relative one as the services resolve it: against /)
            .map_or_else(default_data_dir, |d| Path::new("/").join(d));
        // (a relative one is in the new data directory, unless `..` leads
        // out of it: then it is a place apart, like an absolute one)
        if same_dir(&configured_dir, data_dir) || list.is_relative() && !escapes(&list, data_dir) {
            return Ok(Some(list));
        }
        // (where the old config's servers read it: a relative one from
        // their own data directory)
        let list = if list.is_relative() {
            joined(&list, &configured_dir)
        } else {
            list
        };
        if within(&list, &configured_dir) {
            return Ok(None);
        }
        // (also one not there yet: the first revocation creates it, and
        // the old data directory's servers would watch it too)
        Err(format!(
            "{} keeps its revocation list apart, in {}, for the data directory {}. \
             Set COREVPN_REVOCATION_LIST to where the list for {} goes (e.g. \
             /var/lib/corevpn-revocation/<name>.json, which the web UI can write; \
             or the same list, to share it)",
            path.display(),
            list.display(),
            configured_dir.display(),
            data_dir.display()
        ))
    }

    /// Where `setup` should put the CA key of a new PKI in `data_dir`,
    /// given the config file at `path` it replaces: that config's
    /// `security.ca_key` if it is relative (under the data directory) or the
    /// config is for `data_dir` (its `server.data_dir`, default included),
    /// else `None` (the default, `data_dir/ca.key`). An absolute key kept
    /// apart for another data directory is an error: replacing it would lose
    /// that CA, and the default would put the new key in the server's reach,
    /// so the caller must say where it goes (`COREVPN_CA_KEY`). A missing or
    /// empty config counts as none; an unreadable or invalid one is an
    /// error.
    pub fn ca_key_for_new_pki(
        path: &Path,
        data_dir: &Path,
    ) -> std::result::Result<Option<PathBuf>, String> {
        // (no config counts as none; one that cannot be read may name a
        // place: an error)
        let content = match std::fs::read_to_string(path) {
            Ok(content) => content,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(format!(
                    "Cannot read {}, which may say where the CA key or revocation list \
                     goes: run setup as a user that can (e.g. root)",
                    path.display()
                ) + &format!(" ({e})"));
            }
        };
        // (one with nothing but comments, which parses as an empty table,
        // is no config)
        if is_blank_config(&content) {
            return Ok(None);
        }
        let value = match toml::from_str::<toml::Value>(&content) {
            Ok(value) => value,
            // (any other may
            // name a place, which a typo elsewhere must not hide)
            Err(e) => {
                return Err(format!(
                    "{} is not valid TOML ({e}), and may say where the CA key or \
                     revocation list goes: fix it, then run setup again",
                    path.display()
                ));
            }
        };
        let Some(key) = value
            .get("security")
            .and_then(|s| s.get("ca_key"))
            .and_then(|k| k.as_str())
            .filter(|k| !k.is_empty())
            .map(PathBuf::from)
        else {
            return Ok(None);
        };
        let configured_dir = value
            .get("server")
            .and_then(|s| s.get("data_dir"))
            .and_then(|d| d.as_str())
            // (a relative one as the services resolve it: against /)
            .map_or_else(default_data_dir, |d| Path::new("/").join(d));
        // (a relative one is in the new data directory, unless `..` leads
        // out of it: then it is a place apart, like an absolute one, and may
        // be the old CA's key)
        if same_dir(&configured_dir, data_dir) || key.is_relative() && !escapes(&key, data_dir) {
            return Ok(Some(key));
        }
        // (where the old config's services read it: a relative one from
        // their own data directory; and where the same name puts it now)
        let (key, new_key) = if key.is_relative() {
            (joined(&key, &configured_dir), joined(&key, data_dir))
        } else {
            (key.clone(), key)
        };
        // In the old data directory, not kept apart: the new one's default
        if within(&key, &configured_dir) {
            return Ok(None);
        }
        // (a key that does not exist yet, e.g. the packaged default on a
        // fresh install, belongs to no CA: the new one's goes there; nor
        // may it replace another key where the name now leads)
        if !key.exists() && !new_key.exists() {
            return Ok(Some(new_key));
        }
        Err(format!(
            "{} keeps its CA key apart, in {}, for the data directory {}. Set \
             COREVPN_CA_KEY to where the new CA's key for {} goes (e.g. \
             /var/lib/corevpn-ca/<name>.key, out of the VPN server's reach; \
             or {}/ca.key to keep it with the data)",
            path.display(),
            key.display(),
            configured_dir.display(),
            data_dir.display(),
            data_dir.display()
        ))
    }

    /// Whether `key`, the CA key's place `COREVPN_CA_KEY` names for a new
    /// PKI in `data_dir`, may take it, given the config file at `path` it
    /// replaces: an existing key apart from `data_dir`, while that config is
    /// for another data directory, is that one's CA key (others may share
    /// it), which the new one would replace: an error. `services_key` is
    /// the `COREVPN_CA_KEY` that config's services get, as their init
    /// system gives it (a systemd drop-in's included; the web UI's, which
    /// issues with it), if any. A missing or blank config counts as none;
    /// an unreadable or invalid one is an error.
    pub fn check_env_ca_key_for_new_pki(
        path: &Path,
        data_dir: &Path,
        key: &Path,
        services_key: Option<&Path>,
    ) -> std::result::Result<(), String> {
        let content = match std::fs::read_to_string(path) {
            Ok(content) => content,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(format!(
                    "Cannot read {}, which says whose CA key {} is: run setup as a \
                     user that can (e.g. root) ({e})",
                    path.display(),
                    key.display()
                ));
            }
        };
        // (one with nothing but comments, which parses as an empty table,
        // is no config)
        if is_blank_config(&content) {
            return Ok(());
        }
        let value = match toml::from_str::<toml::Value>(&content) {
            Ok(value) => value,
            Err(e) => {
                return Err(format!(
                    "{} is not valid TOML ({e}), and says whose CA key {} is: fix it, \
                     then run setup again",
                    path.display(),
                    key.display()
                ));
            }
        };
        let configured_dir = value
            .get("server")
            .and_then(|s| s.get("data_dir"))
            .and_then(|d| d.as_str())
            // (a relative one as the services resolve it: against /)
            .map_or_else(default_data_dir, |d| Path::new("/").join(d));
        let at = joined(key, data_dir);
        // (a key inside the new data directory is refused too if it is the
        // one the replaced config uses, as `ca_key_for_new_pki` refuses it)
        if same_dir(&configured_dir, data_dir) || !at.exists() {
            return Ok(());
        }
        // (only the key that config's services use: their environment's,
        // else its own security.ca_key, else its data directory's ca.key;
        // another existing file there is no CA key of theirs)
        let from_env = services_key.map(Path::to_path_buf);
        let theirs = from_env
            .or_else(|| {
                value
                    .get("security")
                    .and_then(|s| s.get("ca_key"))
                    .and_then(|k| k.as_str())
                    .filter(|k| !k.is_empty())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| PathBuf::from("ca.key"));
        if joined(&theirs, &configured_dir) != at {
            return Ok(());
        }
        Err(format!(
            "COREVPN_CA_KEY names {}, the CA key in use for the data directory {} \
             ({}): a new PKI in {} would replace it. First name another place for \
             the new CA's key (e.g. /var/lib/corevpn-ca/<name>.key) in COREVPN_CA_KEY \
             in the services' environment file and for setup alike (setup requires \
             the two to agree), then run setup again; the services take the new \
             place, and the new PKI, as they restart",
            at.display(),
            configured_dir.display(),
            path.display(),
            data_dir.display()
        ))
    }

    /// The data directory (default included) and `security.ca_key` the
    /// config file at `path` names, or `None` if it is missing or blank; an
    /// unreadable or invalid one is an error (it may name either)
    pub fn data_dir_and_ca_key_of(
        path: &Path,
    ) -> std::result::Result<Option<(PathBuf, Option<PathBuf>)>, String> {
        let content = match std::fs::read_to_string(path) {
            Ok(content) => content,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(format!(
                    "Cannot read {}, which may name a CA key in use: run setup as a user \
                     that can (e.g. root) ({e})",
                    path.display()
                ));
            }
        };
        // (one with nothing but comments, which parses as an empty table,
        // is no config)
        if is_blank_config(&content) {
            return Ok(None);
        }
        let value = match toml::from_str::<toml::Value>(&content) {
            Ok(value) => value,
            Err(e) => {
                return Err(format!(
                    "{} is not valid TOML ({e}), and may name a CA key in use: fix it, \
                     then run setup again",
                    path.display()
                ));
            }
        };
        let data_dir = value
            .get("server")
            .and_then(|s| s.get("data_dir"))
            .and_then(|d| d.as_str())
            // (a relative one as the services resolve it: against /)
            .map_or_else(default_data_dir, |d| Path::new("/").join(d));
        let ca_key = value
            .get("security")
            .and_then(|s| s.get("ca_key"))
            .and_then(|k| k.as_str())
            .filter(|k| !k.is_empty())
            .map(PathBuf::from);
        Ok(Some((data_dir, ca_key)))
    }

    /// The revocation list the config file at `path` names (its
    /// `security.revocation_list`, resolved against its data directory, or
    /// the default there), or `None` if it is missing or blank; an
    /// unreadable or invalid one is an error (it may name any place)
    pub fn revocation_list_of(path: &Path) -> std::result::Result<Option<PathBuf>, String> {
        let content = match std::fs::read_to_string(path) {
            Ok(content) => content,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(format!(
                    "Cannot read {}, which may name a revocation list: run setup as a \
                     user that can (e.g. root) ({e})",
                    path.display()
                ));
            }
        };
        // (one with nothing but comments, which parses as an empty table,
        // is no config)
        if is_blank_config(&content) {
            return Ok(None);
        }
        let value = match toml::from_str::<toml::Value>(&content) {
            Ok(value) => value,
            Err(e) => {
                return Err(format!(
                    "{} is not valid TOML ({e}), and may name a revocation list: fix it, \
                     then run setup again",
                    path.display()
                ));
            }
        };
        let data_dir = value
            .get("server")
            .and_then(|s| s.get("data_dir"))
            .and_then(|d| d.as_str())
            // (a relative one as the services resolve it: against /)
            .map_or_else(default_data_dir, |d| Path::new("/").join(d));
        let list = value
            .get("security")
            .and_then(|s| s.get("revocation_list"))
            .and_then(|l| l.as_str())
            .filter(|l| !l.is_empty())
            .unwrap_or("revoked-clients.json");
        Ok(Some(data_dir.join(list)))
    }

    /// Get DH parameters path (for compatibility)
    pub fn dh_path(&self) -> PathBuf {
        self.server.data_dir.join("dh.pem")
    }
}

/// Makes a rename into `path`'s directory durable: syncs that directory
/// (best effort, and Unix only: a crash after it never brings back the
/// old file, e.g. an old config next to a new PKI)
pub fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        let dir = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// The tls-auth key files `client_ta_key` has read: the SHA-256 of the key
/// read from each, and whether it appeared after none was found (warned
/// about on each issue), or `None` for one found with no key first
type TaKeysSeen = std::collections::HashMap<PathBuf, Option<([u8; 32], bool)>>;

/// Forgets the tls-auth key file `path` as `client_ta_key` has read it, as
/// a restart of the web UI does
#[cfg(test)]
pub(crate) fn forget_ta_key_seen(path: &Path) {
    ta_keys_seen()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(path);
}

/// A tls-auth key other than (or none where there was) the one this
/// process read first, which the running VPN server still uses: refused
/// until both are restarted (see [`ServerConfig::client_ta_key`])
#[derive(Debug)]
pub struct TlsAuthKeyChanged(String);

impl std::fmt::Display for TlsAuthKeyChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TlsAuthKeyChanged {}

/// Whether `e`, from [`ServerConfig::client_ta_key`], is a
/// [`TlsAuthKeyChanged`] refusal, not a failure to read the key
pub fn is_tls_auth_key_changed(e: &std::io::Error) -> bool {
    e.get_ref()
        .is_some_and(|inner| inner.is::<TlsAuthKeyChanged>())
}

fn ta_keys_seen() -> &'static std::sync::Mutex<TaKeysSeen> {
    static SEEN: std::sync::OnceLock<std::sync::Mutex<TaKeysSeen>> = std::sync::OnceLock::new();
    SEEN.get_or_init(Default::default)
}

/// Serialize a SecretString as a plain string (into a config kept private)
fn serialize_secret_string<S>(
    secret: &SecretString,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(secret.expose_secret())
}

/// Serialize an Option<SecretString> as its value (only when set)
fn serialize_optional_secret_string<S>(
    secret: &Option<SecretString>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match secret {
        Some(secret) => serializer.serialize_some(secret.expose_secret()),
        None => serializer.serialize_none(),
    }
}

/// Whether a file with `mode` and group `gid` is readable by others than
/// the services (group `services`) and root: by all, or by another group
#[cfg(unix)]
fn mode_exposes(mode: u32, gid: u32, services: Option<u32>) -> bool {
    mode & 0o004 != 0 || (mode & 0o040 != 0 && gid != 0 && Some(gid) != services)
}

#[cfg(all(test, unix))]
#[test]
fn a_secret_is_exposed_by_all_or_another_group() {
    assert!(mode_exposes(0o644, 0, Some(990)));
    assert!(!mode_exposes(0o640, 990, Some(990)));
    assert!(!mode_exposes(0o640, 0, Some(990)));
    // (another group, e.g. `users`)
    assert!(mode_exposes(0o640, 100, Some(990)));
    assert!(mode_exposes(0o640, 100, None));
    assert!(!mode_exposes(0o600, 100, Some(990)));
}

/// The id of the group `name`, as the system's name service (NSS) gives it
fn group_named(name: &str) -> Option<u32> {
    #[cfg(unix)]
    {
        nix::unistd::Group::from_name(name)
            .ok()
            .flatten()
            .map(|g| g.gid.as_raw())
    }
    #[cfg(not(unix))]
    {
        let _ = name;
        None
    }
}

/// Deserialize a SecretString from a regular string
fn deserialize_secret_string<'de, D>(deserializer: D) -> std::result::Result<SecretString, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s = String::deserialize(deserializer)?;
    Ok(SecretString::new(s))
}

/// Deserialize an Option<SecretString> from an Option<String>
fn deserialize_optional_secret_string<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<SecretString>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    Ok(opt.map(SecretString::new))
}

#[cfg(test)]
mod tests {
    #[test]
    fn dot_dot_after_a_link_is_taken_where_the_link_leads() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let elsewhere = dir.path().join("ca/sub");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&elsewhere, data.join("keys")).unwrap();
            let key = Path::new("keys/../ca.key");
            assert_eq!(
                super::joined(key, &data),
                dir.path().canonicalize().unwrap().join("ca/ca.key")
            );
            assert!(super::escapes(key, &data));
        }
    }

    #[test]
    fn mountinfo_escapes_beyond_a_byte_are_kept_as_written() {
        assert_eq!(super::unescape_mountinfo(b"/a\\040b"), b"/a b");
        assert_eq!(super::unescape_mountinfo(b"/a\\377"), b"/a\xff");
        // (\400 and up are no byte: kept, never overflowing)
        assert_eq!(super::unescape_mountinfo(b"/a\\500b"), b"/a\\500b");
        assert_eq!(super::unescape_mountinfo(b"/a\\777"), b"/a\\777");
    }

    #[test]
    fn a_mount_named_in_another_encoding_hides_no_other() {
        // (a Latin-1 label, not UTF-8, on one line; the config bind-mounted
        // on another)
        let info = b"36 35 98:0 / /media/caf\xe9 rw - vfat /dev/sdb1 rw\n\
                     37 35 98:0 /c /etc/corevpn/config.toml rw - ext4 /dev/sda1 rw\n";
        assert!(super::lists_mount_point(
            info,
            Path::new("/etc/corevpn/config.toml")
        ));
        assert!(!super::lists_mount_point(info, Path::new("/etc/corevpn")));
    }

    #[test]
    fn directories_not_there_yet_compare_resolved() {
        let dir = tempfile::tempdir().unwrap();
        let new = dir.path().join("srv/corevpn");
        let spelled = dir.path().join("srv/vpn/../corevpn");
        assert!(same_dir(&new, &spelled));
        assert!(!same_dir(&new, &dir.path().join("srv/other")));
        assert!(within(&spelled.join("ca.key"), &new));
    }

    #[test]
    fn a_new_pki_reuses_only_its_own_ca_key_location() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let data = Path::new("/var/lib/corevpn");
        let read = |content: &str, data_dir: &Path| {
            std::fs::write(&path, content).unwrap();
            ServerConfig::ca_key_for_new_pki(&path, data_dir)
        };
        assert_eq!(
            ServerConfig::ca_key_for_new_pki(&path, data),
            Ok(None),
            "absent"
        );
        assert!(
            read("not toml [", data).is_err(),
            "invalid: may hide a setting"
        );
        assert_eq!(read("# nothing yet\n\n", data), Ok(None), "only comments");
        // (one that cannot be read may name a place: an error, for both)
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(
            ServerConfig::ca_key_for_new_pki(&path, data).is_err(),
            "unreadable"
        );
        assert!(
            ServerConfig::revocation_list_for_new_pki(&path, data).is_err(),
            "unreadable"
        );
        std::fs::remove_dir(&path).unwrap();
        assert_eq!(
            read("[server]\npublic_host = \"x\"\n", data),
            Ok(None),
            "unset"
        );
        assert_eq!(read("[security]\nca_key = \"\"\n", data), Ok(None), "empty");
        // (a relative key leading out of the new data directory through
        // `..` is a place apart: the old CA's key there is never replaced)
        let new = dir.path().join("new");
        std::fs::create_dir_all(dir.path().join("ca")).unwrap();
        let up = "[server]\ndata_dir = \"/var/lib/corevpn\"\n[security]\nca_key = \"../ca/ca.key\"\nrevocation_list = \"../ca/list.json\"\n";
        assert_eq!(
            read(up, &new),
            Ok(Some(dir.path().canonicalize().unwrap().join("ca/ca.key"))),
            "none there yet"
        );
        std::fs::write(dir.path().join("ca/ca.key"), "old").unwrap();
        assert!(read(up, &new).is_err(), "the old CA's");
        std::fs::write(&path, up).unwrap();
        std::fs::write(dir.path().join("ca/list.json"), "[]").unwrap();
        assert!(
            ServerConfig::revocation_list_for_new_pki(&path, &new).is_err(),
            "the old list"
        );
        // (the old config's services read a relative key from their own
        // data directory: that is the key kept apart)
        let old_dir = dir.path().join("a/b");
        std::fs::create_dir_all(&old_dir).unwrap();
        let deep = format!(
            "[server]\ndata_dir = \"{}\"\n[security]\nca_key = \"../../ca/ca.key\"\n\
             revocation_list = \"../../ca/list.json\"\n",
            old_dir.display()
        );
        let elsewhere = dir.path().join("n1/n2/n3");
        assert!(
            read(&deep, &elsewhere).is_err(),
            "the old CA's, by its own data directory"
        );
        std::fs::write(&path, &deep).unwrap();
        assert!(
            ServerConfig::revocation_list_for_new_pki(&path, &elsewhere)
                .unwrap_err()
                .contains(
                    &dir.path()
                        .canonicalize()
                        .unwrap()
                        .join("ca/list.json")
                        .display()
                        .to_string()
                ),
            "the old list, by its own data directory"
        );
        assert_eq!(
            read("[security]\nca_key = \"keys/ca.key\"\n", &new),
            Ok(Some(PathBuf::from("keys/ca.key"))),
            "inside"
        );
        // (a place apart that is never there, whatever this host has
        // installed, e.g. the packaged /var/lib/corevpn-ca/ca.key)
        let key = dir.path().join("pkg-ca/ca.key");
        let same = format!(
            "[server]\ndata_dir = \"/var/lib/corevpn\"\n[security]\nca_key = {:?}\n",
            key.display().to_string()
        );
        assert_eq!(read(&same, data), Ok(Some(key.clone())));
        // Without data_dir, the config is for the default one
        let default = format!("[security]\nca_key = {:?}\n", key.display().to_string());
        assert_eq!(read(&default, &default_data_dir()), Ok(Some(key.clone())));
        // A key that does not exist yet (e.g. the packaged default on a
        // fresh install) belongs to no CA: a new PKI anywhere uses it
        assert_eq!(read(&same, Path::new("/srv/new")), Ok(Some(key.clone())));
        // An existing CA's key, for another directory: a new PKI elsewhere
        // neither takes it over nor silently puts its own in the server's
        // reach
        let existing = dir.path().join("kept.key");
        std::fs::write(&existing, "key").unwrap();
        let kept = format!(
            "[server]\ndata_dir = \"/var/lib/corevpn\"\n[security]\nca_key = {:?}\n",
            existing.display().to_string()
        );
        assert!(read(&kept, Path::new("/srv/new")).is_err());
        // A key in the old data directory (even spelled out) was not kept
        // apart: the new directory's default
        let inside = "[server]\ndata_dir = \"/var/lib/corevpn\"\n\
                      [security]\nca_key = \"/var/lib/corevpn/sub/ca.key\"\n";
        assert_eq!(read(inside, Path::new("/srv/new")), Ok(None));
        // Spelled differently, the same directory
        let here = std::env::current_dir().unwrap();
        let dotted = "[server]\ndata_dir = \"./y\"\n[security]\nca_key = \"/k/ca.key\"\n";
        assert_eq!(
            read(dotted, Path::new("y")),
            Ok(Some(PathBuf::from("/k/ca.key")))
        );
        assert_eq!(
            read(dotted, &here.join("y")),
            Ok(Some(PathBuf::from("/k/ca.key")))
        );
        // The services' environment file
        let env = dir.path().join("environment");
        std::fs::write(
            &env,
            "# x\nCOREVPN_CA_KEY=/a\nexport\tCOREVPN_CA_KEY=\"/b\"\nexportX=1\nOTHER=1\n",
        )
        .unwrap();
        // (`export`, as the OpenRC services' shell reads it; under systemd
        // an `export` line for the variable is refused as unclear)
        let text = std::fs::read_to_string(&env).unwrap();
        assert_eq!(
            env_text_value(&text, "COREVPN_CA_KEY", true).as_deref(),
            Some("/b")
        );
        assert!(exports(&text, "COREVPN_CA_KEY"));
        // (a quoted value followed by other text is refused under systemd)
        if !Path::new("/run/openrc").is_dir() {
            let quoted = dir.path().join("quoted");
            std::fs::write(&quoted, "COREVPN_CA_KEY=\"/k\" # moved\n").unwrap();
            assert!(env_file_value(&quoted, "COREVPN_CA_KEY").is_err());
            std::fs::write(&quoted, "COREVPN_CA_KEY=\"/k\" \n").unwrap();
            assert_eq!(
                env_file_value(&quoted, "COREVPN_CA_KEY")
                    .unwrap()
                    .as_deref(),
                Some("/k")
            );
        }
        // (a variable no `export` line sets reads as ever)
        assert_eq!(
            env_file_value(&env, "COREVPN_REVOCATION_LIST").unwrap(),
            None
        );
        // (blanks around `=`, as systemd reads it; a longer name is another)
        // (parsed as systemd reads it, whatever this host runs)
        assert_eq!(
            env_text_value(
                "COREVPN_CA_KEY = /c \nCOREVPN_CA_KEYS=/d\n",
                "COREVPN_CA_KEY",
                false
            )
            .as_deref(),
            Some("/c")
        );
        // (under OpenRC, a blank after `=` ends an empty value, and `VAR =`
        // sets nothing)
        assert_eq!(
            env_text_value("COREVPN_CA_KEY= # set later\n", "COREVPN_CA_KEY", true),
            None
        );
        // (a prefix assignment for a command, which may leave the shell's
        // value or, e.g. with `:`, set it: kept as written, never guessed)
        assert!(
            env_text_value_as_written(
                "COREVPN_CA_KEY=/k\nCOREVPN_CA_KEY= true\n",
                "COREVPN_CA_KEY",
                true
            )
            .1
        );
        assert_eq!(
            env_text_value("COREVPN_CA_KEY= # set later\n", "COREVPN_CA_KEY", true),
            None
        );
        // (a command named so, which sets nothing: no plain assignment,
        // so kept as written under OpenRC, never guessed)
        assert!(env_text_value_as_written("COREVPN_CA_KEY = /x\n", "COREVPN_CA_KEY", true).1);
        assert_eq!(
            env_text_value("COREVPN_CA_KEY = /x\n", "COREVPN_CA_KEY", false).as_deref(),
            Some("/x")
        );
        assert!(exports("export COREVPN_CA_KEY=/x\n", "COREVPN_CA_KEY"));
        assert!(!exports(
            "COREVPN_CA_KEY=/x\nexport OTHER=1\n",
            "COREVPN_CA_KEY"
        ));
        assert!(same_place(
            Path::new("rel/ta.key"),
            &Path::new("rel").join("ta.key")
        ));
        assert!(same_place(
            Path::new("rel/keys/../ta.key"),
            Path::new("rel/ta.key")
        ));
        assert!(!same_place(
            Path::new("rel/ca.key"),
            Path::new("rel/ta.key")
        ));
        let comment = "COREVPN_CA_KEY=/k/ca.key\t#old #note\n";
        assert_eq!(
            env_text_value(comment, "COREVPN_CA_KEY", true).as_deref(),
            Some("/k/ca.key"),
            "openrc"
        );
        assert_eq!(
            env_text_value(comment, "COREVPN_CA_KEY", false).as_deref(),
            Some("/k/ca.key\t#old #note"),
            "systemd"
        );
        assert_eq!(
            env_text_value("COREVPN_CA_KEY=\"/k # x\"\n", "COREVPN_CA_KEY", true).as_deref(),
            Some("/k # x"),
            "quoted"
        );
        assert_eq!(
            env_text_value("COREVPN_CA_KEY=\"/k\"  # note\n", "COREVPN_CA_KEY", true).as_deref(),
            Some("/k"),
            "quoted, then a comment"
        );
        assert_eq!(
            env_text_value("COREVPN_CA_KEY='/k'\t#n\n", "COREVPN_CA_KEY", true).as_deref(),
            Some("/k"),
            "single-quoted, then a comment"
        );
        // (a `#` straight after the quote is no comment: not the quoted form)
        assert_eq!(
            env_text_value("COREVPN_CA_KEY=\"/k\"#x\n", "COREVPN_CA_KEY", true).as_deref(),
            Some("/k#x")
        );
        assert_eq!(
            env_text_value("COREVPN_CA_KEY=\"/a\" \"/b\"\n", "COREVPN_CA_KEY", false).as_deref(),
            Some("\"/a\" \"/b\"")
        );
        // (`VAR=x cmd` under OpenRC, which sets VAR for cmd alone, or for
        // the shell too with e.g. `:`: kept as written, never guessed)
        for line in [
            "COREVPN_CA_KEY=\"/a\" \"/b\"",
            "COREVPN_CA_KEY=/x true",
            "COREVPN_CA_KEY=\"/x\" true",
            "COREVPN_CA_KEY=\"/x\"y true",
            "COREVPN_CA_KEY=/x :",
            "COREVPN_CA_KEY=\"/a b\" COREVPN_X=1",
            "COREVPN_CA_KEY= :",
        ] {
            let (value, as_written) = env_text_value_as_written(
                &format!("COREVPN_CA_KEY=/k\n{line}\n"),
                "COREVPN_CA_KEY",
                true,
            );
            assert!(as_written, "{line}");
            assert!(value.is_some(), "{line}");
        }
        // (a quoted value starting with the other quote is no unclear one)
        assert_eq!(
            env_text_value_as_written("COREVPN_CA_KEY=\"'x'\"\n", "COREVPN_CA_KEY", false),
            (Some("'x'".to_string()), false)
        );
        assert_eq!(
            env_text_value_as_written("COREVPN_CA_KEY=\"/k\" # c\n", "COREVPN_CA_KEY", false),
            (Some("\"/k\" # c".to_string()), true)
        );
        std::fs::write(&env, "COREVPN_CA_KEY=/a\n").unwrap();
        assert_eq!(
            env_file_value(&dir.path().join("none"), "COREVPN_CA_KEY").unwrap(),
            None
        );
        // One that cannot be read may set it: an error, not "unset"
        assert!(env_file_value(dir.path(), "COREVPN_CA_KEY").is_err());

        // The revocation list carries over only for the same directory
        let list = "[server]\ndata_dir = \"/var/lib/corevpn\"\n\
                    [security]\nrevocation_list = \"/var/lib/corevpn-revocation/r.json\"\n";
        std::fs::write(&path, list).unwrap();
        assert_eq!(
            ServerConfig::revocation_list_for_new_pki(&path, data),
            Ok(Some(PathBuf::from("/var/lib/corevpn-revocation/r.json")))
        );
        // Not there yet, for another directory: still the caller's choice
        // (the old directory's servers would watch it once created)
        assert!(ServerConfig::revocation_list_for_new_pki(&path, Path::new("/srv/new")).is_err());
        // An existing list kept apart for another directory: the caller
        // must choose
        let existing = dir.path().join("kept.json");
        std::fs::write(&existing, "{}").unwrap();
        let kept = format!(
            "[server]\ndata_dir = \"/var/lib/corevpn\"\n[security]\nrevocation_list = {:?}\n",
            existing.display().to_string()
        );
        std::fs::write(&path, kept).unwrap();
        assert!(ServerConfig::revocation_list_for_new_pki(&path, Path::new("/srv/new")).is_err());
        // In the old data directory: the new one's default
        let inside = "[server]\ndata_dir = \"/var/lib/corevpn\"\n\
                      [security]\nrevocation_list = \"/var/lib/corevpn/sub/r.json\"\n";
        std::fs::write(&path, inside).unwrap();
        assert_eq!(
            ServerConfig::revocation_list_for_new_pki(&path, Path::new("/srv/new")),
            Ok(None)
        );
        // A relative key is under whichever data directory
        let relative = "[server]\ndata_dir = \"/srv/old\"\n[security]\nca_key = \"ca/ca.key\"\n";
        assert_eq!(read(relative, data), Ok(Some(PathBuf::from("ca/ca.key"))));
    }

    #[test]
    fn ca_key_location() {
        let mut config = ServerConfig::default_config("vpn.example.com");
        assert_eq!(config.ca_key_path(), config.server.data_dir.join("ca.key"));
        config.apply_ca_key_override(Some("".into()));
        assert_eq!(config.ca_key_path(), config.server.data_dir.join("ca.key"));
        config.apply_ca_key_override(Some("/var/lib/corevpn-ca/ca.key".into()));
        assert_eq!(
            config.ca_key_path(),
            PathBuf::from("/var/lib/corevpn-ca/ca.key")
        );
        config.security.ca_key = Some(PathBuf::from("ca/ca.key"));
        assert_eq!(
            config.ca_key_path(),
            config.server.data_dir.join("ca/ca.key")
        );
    }

    #[test]
    fn revocation_list_env_override() {
        let mut config = ServerConfig::default_config("vpn.example.com");
        let default = config.revocation_list_path();
        config.apply_revocation_list_override(None);
        config.apply_revocation_list_override(Some("".into()));
        assert_eq!(config.revocation_list_path(), default);
        config.apply_revocation_list_override(Some("/shared/revoked.json".into()));
        assert_eq!(
            config.revocation_list_path(),
            PathBuf::from("/shared/revoked.json")
        );
        // An empty value is the default, not the data directory itself
        config.security.revocation_list = Some(PathBuf::new());
        assert_eq!(
            config.revocation_list_path(),
            config.server.data_dir.join("revoked-clients.json")
        );
        // Relative paths are under the data directory, not the CWD
        config.apply_revocation_list_override(Some("lists/revoked.json".into()));
        assert_eq!(
            config.revocation_list_path(),
            config.server.data_dir.join("lists/revoked.json")
        );
    }

    use super::*;

    #[test]
    fn a_blank_config_names_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "# not filled in yet\n\n").unwrap();
        assert_eq!(ServerConfig::data_dir_and_ca_key_of(&path), Ok(None));
        assert_eq!(ServerConfig::revocation_list_of(&path), Ok(None));
    }

    #[test]
    fn an_expanded_double_quoted_openrc_value_is_refused_not_guessed() {
        let (_, as_written) =
            env_text_value_as_written("COREVPN_CA_KEY=\"$BASE/ca.key\"\n", "COREVPN_CA_KEY", true);
        assert!(as_written);
        let (value, as_written) =
            env_text_value_as_written("COREVPN_CA_KEY='$BASE/ca.key'\n", "COREVPN_CA_KEY", true);
        assert!(!as_written);
        assert_eq!(value.as_deref(), Some("$BASE/ca.key"));
    }

    #[cfg(unix)]
    #[test]
    fn a_save_through_a_link_to_nothing_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("config.toml");
        std::os::unix::fs::symlink(dir.path().join("managed.toml"), &link).unwrap();
        let config = ServerConfig::default_config("vpn.example.com");
        assert!(config.save(&link).is_err());
        assert!(link.is_symlink());
        assert!(!dir.path().join("managed.toml").exists());
    }

    #[test]
    fn a_backslash_outside_openrc_is_refused_not_guessed() {
        for line in [
            "COREVPN_CA_KEY=/srv/ca\\ keys/ca.key\n",
            "COREVPN_CA_KEY=\"/a\\b\"\n",
        ] {
            let (_, as_written) = env_text_value_as_written(line, "COREVPN_CA_KEY", false);
            assert!(as_written, "{line}");
        }
        let (_, as_written) =
            env_text_value_as_written("COREVPN_CA_KEY=/srv/ca.key\n", "COREVPN_CA_KEY", false);
        assert!(!as_written);
    }

    #[test]
    fn mountinfo_escapes_are_decoded() {
        assert_eq!(
            unescape_mountinfo(b"/etc/core\\040vpn/config.toml"),
            b"/etc/core vpn/config.toml"
        );
        assert_eq!(unescape_mountinfo(b"/a\\b\\0"), b"/a\\b\\0");
        // (only where /proc/self/mountinfo tells it: elsewhere, e.g.
        // macOS, never one)
        #[cfg(target_os = "linux")]
        assert!(is_mount_point(Path::new("/")));
        assert!(!is_mount_point(Path::new("/nonexistent-corevpn-test")));
    }

    #[test]
    fn shell_syntax_in_an_unquoted_openrc_value_is_refused_not_guessed() {
        for line in [
            "COREVPN_CA_KEY=/var/lib/corevpn-ca/\"office\".key\n",
            "COREVPN_CA_KEY=~corevpn/ca.key\n",
            "COREVPN_CA_KEY=/x/*.key\n",
            "COREVPN_CA_KEY=/srv/ca\\ keys/ca.key\n",
            "COREVPN_CA_KEY=/x/ca.key;\n",
            // (shell syntax joined to a quoted value, e.g. `;` ending it)
            "COREVPN_CA_KEY=\"/x/ca.key\";\n",
            "COREVPN_CA_KEY='/x/ca.key'&\n",
            "COREVPN_CA_KEY=\"/x/ca\"*.key\n",
            "COREVPN_CA_KEY='/x/ca.key'|cat\n",
        ] {
            let (value, as_written) = env_text_value_as_written(line, "COREVPN_CA_KEY", true);
            assert!(as_written, "{line}");
            assert!(value.is_some());
        }
        let (value, as_written) =
            env_text_value_as_written("COREVPN_CA_KEY=/x/ca.key\n", "COREVPN_CA_KEY", true);
        assert!(!as_written);
        assert_eq!(value.as_deref(), Some("/x/ca.key"));
    }

    #[test]
    fn a_line_another_value_carries_on_is_no_assignment() {
        for openrc in [true, false] {
            for text in [
                "OTHER=\"a\nCOREVPN_CA_KEY=/var/lib/corevpn-ca/ca.key\"\n",
                "OTHER=foo \\\nCOREVPN_CA_KEY=/var/lib/corevpn-ca/ca.key\n",
                "OTHER='a\nb\nCOREVPN_CA_KEY=/x'\n",
                // (carried on twice, the middle line with no `=`)
                "OTHER=a \\\nb \\\nCOREVPN_CA_KEY=/x\n",
                // (a `="` in a carried-on line opens no quote to systemd)
                "OTHER=a \\\nX=\"y \\\nCOREVPN_CA_KEY=/x\n",
            ] {
                let (value, as_written) = env_text_value_as_written(text, "COREVPN_CA_KEY", openrc);
                assert!(as_written, "{text:?} (openrc: {openrc})");
                assert!(value.is_some());
            }
            // (more than one assignment on a line, under OpenRC)
            if openrc {
                for text in [
                    "COREVPN_REVOCATION_LIST=/r/list.json COREVPN_CA_KEY=/x\n",
                    "COREVPN_CA_KEY=/x COREVPN_REVOCATION_LIST=/r/list.json\n",
                    "export A=1 COREVPN_CA_KEY=/x\n",
                    "X=1;COREVPN_CA_KEY=/x\n",
                    ": ${COREVPN_CA_KEY:=/x}\n",
                    "true && COREVPN_CA_KEY=/x\n",
                    ". /etc/corevpn/more.env\n",
                    "source /etc/corevpn/more.env\n",
                ] {
                    let (value, as_written) =
                        env_text_value_as_written(text, "COREVPN_CA_KEY", openrc);
                    assert!(as_written, "{text:?}");
                    assert!(value.is_some());
                }
                // (an expansion or command that may set or clear it)
                for text in [
                    "X=\"${COREVPN_CA_KEY:=/x}\"\n",
                    "X=${COREVPN_CA_KEY=/x}\n",
                    "eval 'COREVPN_CA_KEY=/x'\n",
                    "unset COREVPN_CA_KEY\n",
                    "read COREVPN_CA_KEY\n",
                    "true; unset COREVPN_CA_KEY\n",
                    "\"unset\" COREVPN_CA_KEY\n",
                    "\\unset COREVPN_CA_KEY\n",
                    "for COREVPN_CA_KEY in /x; do :; done\n",
                    "export -n COREVPN_CA_KEY\n",
                    "true && . /etc/corevpn/site.env\n",
                    "X=1; . /etc/other\n",
                    "eval \"$EXTRA\"\n",
                    "X=1 eval \"$EXTRA\"\n",
                    "\"eval\" \"$EXTRA\"\n",
                    "(. /etc/other)\n",
                    "X=$((COREVPN_CA_KEY=0))\n",
                    // (allowed only as written: another value's text too)
                    "COREVPN_EXTRA_ARGS=--opt=x,COREVPN_CA_KEY=y\n",
                    "OTHER=a#COREVPN_CA_KEY=b\n",
                    "X='${COREVPN_CA_KEY:=/x}'\n",
                    "COREVPN_EXTRA_ARGS=\"--note COREVPN_CA_KEY=/x\"\n",
                    "readonly COREVPN_CA_KEY=/x\n",
                    "readonly COREVPN_CA_KEY\n",
                    "readonly A COREVPN_CA_KEY\n",
                    // (any command: it may set anything)
                    "unset OTHER\n",
                    "echo eval . source\n",
                    "[ -n \"$COREVPN_CA_KEY\" ] || unset OTHER\n",
                    "if [ -f /etc/x ]; then . /etc/x; fi\n",
                    "then . /etc/x\n",
                    "{ . /etc/x; }\n",
                    "! . /etc/x\n",
                    "command . /etc/x\n",
                    "X=`cat /etc/x`\n",
                    "X=1 >/tmp/y\n",
                    // (a line carried on, read joined as the shell reads it)
                    "COREVPN_EXTRA=\"a\nb\"; COREVPN_CA_KEY=/other/ca.key\n",
                    "X=a \\\n. /etc/x\n",
                    "X=\"a\nb\" \\\nCOREVPN_CA_KEY=/o\n",
                    // (never closed)
                    "X=\"a\n",
                    "X=$(cat /etc/x\n",
                ] {
                    let (value, as_written) = env_text_value_as_written(
                        &format!("COREVPN_CA_KEY=/k\n{text}"),
                        "COREVPN_CA_KEY",
                        openrc,
                    );
                    assert!(as_written, "{text:?}");
                    assert!(value.is_some());
                }
                // (an unclear line is so whatever follows it: what it ran
                // may, e.g., have made the variable readonly)
                let (value, as_written) = env_text_value_as_written(
                    ". /etc/x\nCOREVPN_CA_KEY=/k\n",
                    "COREVPN_CA_KEY",
                    openrc,
                );
                assert!(as_written);
                assert!(value.is_some());
                // (a bare name, a read, or plain assignments set nothing
                // else: as usual)
                for text in [
                    "COREVPN_CA_KEY=/k\nCOREVPN_ADMIN_PASSWORD='open source rocks'\n",
                    "COREVPN_CA_KEY=/k\nCOREVPN_ADMIN_PASSWORD=\"eval me . now\"\n",
                    "COREVPN_CA_KEY=/k\nA=1 B='x; y' C=\"$(date)\"\n",
                    "COREVPN_CA_KEY=/k\nX=$(cat /etc/x)\n",
                    "COREVPN_CA_KEY=/k\nexport A B=1\n",
                    "COREVPN_CA_KEY=/k\nreadonly OTHER\n",
                    "COREVPN_CA_KEY=/k\nCOREVPN_ADMIN_PASSWORD=pass\u{a0}word\n",
                    "COREVPN_CA_KEY=/k\nA=1\u{c}B=2\n",
                    "COREVPN_CA_KEY=/k\nX=\"a\nb ; . c\"\n",
                    "COREVPN_CA_KEY=/k\nX=a \\\nb=c\n",
                    "COREVPN_CA_KEY=/k\nexport COREVPN_CA_KEY\n",
                    "COREVPN_CA_KEY=/k\nexport COREVPN_CA_KEY \n",
                    "COREVPN_CA_KEY=/k\nOTHER=--key=$COREVPN_CA_KEY\n",
                    "COREVPN_CA_KEY=/k\nX=/srv/${COREVPN_CA_KEY}/y\n",
                ] {
                    assert_eq!(
                        env_text_value_as_written(text, "COREVPN_CA_KEY", openrc),
                        (Some("/k".to_string()), false),
                        "{text:?}"
                    );
                }
                // (a mention in a comment: as usual)
                assert_eq!(
                    env_text_value_as_written(
                        "COREVPN_CA_KEY=/k\n# COREVPN_CA_KEY=/c\nX=1 # Y COREVPN_CA_KEY=/c\n# eval . source\n",
                        "COREVPN_CA_KEY",
                        openrc
                    ),
                    (Some("/k".to_string()), false)
                );
            } else {
                // (a comment ending in a backslash: older systemd carries it
                // on to the next line, newer does not)
                let text = "# moved the key \\\nCOREVPN_CA_KEY=/x\n";
                assert!(env_text_value_as_written(text, "COREVPN_CA_KEY", openrc).1);
                let text = "# a path \\\\\nCOREVPN_CA_KEY=/k\n";
                assert_eq!(
                    env_text_value_as_written(text, "COREVPN_CA_KEY", openrc),
                    (Some("/k".to_string()), false)
                );
            }
            // (closed, or a comment's quote: read as usual)
            for text in [
                "OTHER=\"a\nb\"\nCOREVPN_CA_KEY=/k\n",
                "# it's a comment\nCOREVPN_CA_KEY=/k\n",
                "OTHER=1\nCOREVPN_CA_KEY=/k\n",
            ] {
                let (value, as_written) = env_text_value_as_written(text, "COREVPN_CA_KEY", openrc);
                assert!(!as_written, "{text:?} (openrc: {openrc})");
                assert_eq!(value.as_deref(), Some("/k"), "{text:?} (openrc: {openrc})");
            }
        }
        // (a quote inside an unquoted value: the shell's, never systemd's)
        let text = "OTHER=it's\nCOREVPN_CA_KEY=/k\n";
        assert!(env_text_value_as_written(text, "COREVPN_CA_KEY", true).1);
        assert_eq!(
            env_text_value_as_written(text, "COREVPN_CA_KEY", false),
            (Some("/k".to_string()), false)
        );
    }

    #[test]
    fn a_quote_not_closed_on_its_line_is_refused_not_guessed() {
        for openrc in [true, false] {
            for text in [
                "COREVPN_CA_KEY=\"/srv/ca/ca.key\n\"\n",
                "COREVPN_CA_KEY='/srv/ca/ca.key\n",
            ] {
                let (value, as_written) = env_text_value_as_written(text, "COREVPN_CA_KEY", openrc);
                assert!(as_written, "{text:?} (openrc: {openrc})");
                assert!(value.is_some());
            }
        }
    }

    #[test]
    fn a_second_quote_joined_to_a_value_is_refused_not_guessed() {
        let (value, as_written) =
            env_text_value_as_written("COREVPN_CA_KEY=\"/a\"'/b'\n", "COREVPN_CA_KEY", true);
        assert!(as_written);
        assert!(value.is_some());
        let (value, as_written) =
            env_text_value_as_written("COREVPN_CA_KEY=\"/a\"/b\n", "COREVPN_CA_KEY", true);
        assert!(!as_written);
        assert_eq!(value.as_deref(), Some("/a/b"));
    }

    #[test]
    fn sync_parent_dir_takes_any_path() {
        // (a file in a directory, a bare name, and one with no directory
        // left: never a panic, the sync being best effort)
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.toml");
        std::fs::write(&file, "x").unwrap();
        sync_parent_dir(&file);
        sync_parent_dir(Path::new("config.toml"));
        sync_parent_dir(&dir.path().join("gone").join("config.toml"));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "x");
    }

    #[test]
    fn a_stale_read_of_no_ta_key_after_another_recorded_one_is_read_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = ServerConfig::default_config("vpn.example.com");
        config.server.data_dir = dir.path().to_path_buf();
        config.security.tls_auth = true;
        let key =
            corevpn_crypto::cert::format_static_key(&corevpn_crypto::cert::generate_static_key());
        std::fs::write(dir.path().join("ta.key"), &key).unwrap();
        // (another request read the key and recorded it; this one read
        // before the key was written, and found none)
        assert_eq!(
            config.client_ta_key().unwrap().as_deref(),
            Some(key.as_str())
        );
        assert_eq!(
            config.client_ta_key_from(None).unwrap().as_deref(),
            Some(key.as_str())
        );
    }

    #[test]
    fn a_ta_key_gone_after_one_was_read_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = ServerConfig::default_config("vpn.example.com");
        config.server.data_dir = dir.path().to_path_buf();
        config.security.tls_auth = true;
        // (none yet: issued without, as the server runs)
        assert!(config.client_ta_key().unwrap().is_none());
        let key =
            corevpn_crypto::cert::format_static_key(&corevpn_crypto::cert::generate_static_key());
        let seen = |config: &ServerConfig| {
            ta_keys_seen()
                .lock()
                .unwrap()
                .get(&config.ta_key_path())
                .copied()
        };
        assert_eq!(seen(&config), Some(None));
        std::fs::write(config.ta_key_path(), &key).unwrap();
        // (appeared since: issued with it, with a warning each time, as
        // the server may still run without it; a later change refused)
        assert!(config.client_ta_key().unwrap().is_some());
        assert!(matches!(seen(&config), Some(Some((_, true)))));
        let third =
            corevpn_crypto::cert::format_static_key(&corevpn_crypto::cert::generate_static_key());
        std::fs::write(config.ta_key_path(), &third).unwrap();
        assert!(config.client_ta_key().is_err(), "changed after it appeared");
        std::fs::write(config.ta_key_path(), &key).unwrap();
        // (as after a restart of the web UI)
        forget_ta_key_seen(&config.ta_key_path());
        assert!(config.client_ta_key().unwrap().is_some());
        assert!(matches!(seen(&config), Some(Some(_))));
        assert!(
            config.client_ta_key().unwrap().is_some(),
            "the same key again"
        );
        // (another key since: the server still uses the first)
        let other =
            corevpn_crypto::cert::format_static_key(&corevpn_crypto::cert::generate_static_key());
        std::fs::write(config.ta_key_path(), other).unwrap();
        let changed = config.client_ta_key().unwrap_err();
        assert!(is_tls_auth_key_changed(&changed), "{changed}");
        std::fs::write(config.ta_key_path(), &key).unwrap();
        // (gone, or emptied, since: the server still uses it)
        std::fs::write(config.ta_key_path(), "").unwrap();
        assert!(config.client_ta_key().is_err());
        std::fs::remove_file(config.ta_key_path()).unwrap();
        let gone = config.client_ta_key().unwrap_err();
        assert!(is_tls_auth_key_changed(&gone), "{gone}");
        // (one that cannot be read is no change)
        assert!(!is_tls_auth_key_changed(&std::io::Error::from(
            std::io::ErrorKind::PermissionDenied
        )));
    }

    #[test]
    fn another_lines_non_utf8_bytes_do_not_hide_a_value() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("environment");
        let mut bytes = b"COREVPN_ADMIN_PASSWORD=caf\xe9\nCOREVPN_CA_KEY=/k/ca.key\n".to_vec();
        std::fs::write(&file, &bytes).unwrap();
        assert_eq!(
            env_file_value(&file, "COREVPN_CA_KEY").unwrap().as_deref(),
            Some("/k/ca.key")
        );
        // (a comment naming it, not UTF-8: skipped too)
        let mut commented = bytes.clone();
        commented.extend_from_slice(b"# COREVPN_CA_KEY war fr\xfcher hier\n");
        std::fs::write(&file, &commented).unwrap();
        assert_eq!(
            env_file_value(&file, "COREVPN_CA_KEY").unwrap().as_deref(),
            Some("/k/ca.key")
        );
        // (one that carries on to the next line, which is then no
        // assignment: an error, never read as plainly set)
        for carried in [
            &b"COREVPN_ADMIN_PASSWORD=caf\xe9\\\nCOREVPN_CA_KEY=/srv/x\n"[..],
            &b"OTHER='caf\xe9\nCOREVPN_CA_KEY=/srv/x\n'\n"[..],
        ] {
            std::fs::write(&file, carried).unwrap();
            assert!(
                env_file_value(&file, "COREVPN_CA_KEY").is_err(),
                "{}",
                String::from_utf8_lossy(carried)
            );
        }
        // (after an escaped backslash, `\\\\`, which carries nothing on: read)
        std::fs::write(
            &file,
            b"WIN_PATH=C:\\\\\nCOREVPN_ADMIN_PASSWORD=caf\xe9\nCOREVPN_CA_KEY=/k\n",
        )
        .unwrap();
        assert_eq!(
            env_file_value(&file, "COREVPN_CA_KEY").unwrap().as_deref(),
            Some("/k")
        );
        // (the line setting it, not UTF-8: an error)
        bytes.extend_from_slice(b"COREVPN_CA_KEY=/k/\xe9\n");
        std::fs::write(&file, &bytes).unwrap();
        assert!(env_file_value(&file, "COREVPN_CA_KEY").is_err());
    }

    #[test]
    fn a_ca_key_path_naming_the_variable_is_plain() {
        for openrc in [true, false] {
            assert_eq!(
                env_text_value_as_written(
                    "COREVPN_CA_KEY=/var/lib/corevpn-ca/COREVPN_CA_KEY.pem\n",
                    "COREVPN_CA_KEY",
                    openrc
                ),
                (
                    Some("/var/lib/corevpn-ca/COREVPN_CA_KEY.pem".to_string()),
                    false
                )
            );
        }
    }

    #[test]
    fn a_refused_line_is_the_one_the_reading_refused() {
        // (never the first line merely holding the same text)
        assert_eq!(
            env_text_scan(
                "RUST_LOG=info\nA=1\nB=2\nC=3\nCOREVPN_CA_KEY= info\n",
                "COREVPN_CA_KEY",
                true
            )
            .2,
            Some(5)
        );
        assert_eq!(
            env_text_scan(
                "X=\"/k\" x\nA=1\nCOREVPN_CA_KEY=\"/k\" x\n",
                "COREVPN_CA_KEY",
                false
            )
            .2,
            Some(3)
        );
        // (a line carried on: the number of its first)
        assert_eq!(
            env_text_scan(
                "A=1\nX=\"a\nb\"; COREVPN_CA_KEY=/o\n",
                "COREVPN_CA_KEY",
                true
            )
            .2,
            Some(2)
        );
    }

    #[test]
    fn a_refused_line_is_named_by_its_number_never_its_text() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("environment");
        std::fs::write(&file, "A=1\nCOREVPN_CA_KEY='/k' \"s3cret\"\n").unwrap();
        let e = env_file_value(&file, "COREVPN_CA_KEY")
            .unwrap_err()
            .to_string();
        assert!(e.contains("(line 2)"), "{e}");
        assert!(!e.contains("s3cret"), "{e}");
    }

    #[test]
    fn another_configs_relative_data_dir_is_resolved_against_the_root() {
        // (as the services resolve it, never against setup's directory)
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(&config, "[server]\ndata_dir = \"var/lib/corevpn/office\"\n").unwrap();
        let (data_dir, _) = ServerConfig::data_dir_and_ca_key_of(&config)
            .unwrap()
            .unwrap();
        assert_eq!(data_dir, Path::new("/var/lib/corevpn/office"));
    }

    #[test]
    fn a_saved_config_loads_again_with_its_secrets() {
        let mut config = ServerConfig::default_config("vpn.example.com");
        config.oauth = Some(
            toml::from_str::<OAuthSettings>(
                "provider = \"google\"\nclient_id = \"id\"\nclient_secret = \"s3cret\"\n",
            )
            .unwrap(),
        );
        config.admin.api_key = Some(SecretString::new("k3y".into()));
        let text = config.to_toml().unwrap();
        let loaded: ServerConfig = toml::from_str(&text).unwrap();
        let oauth = loaded.oauth.unwrap();
        assert_eq!(oauth.client_secret.expose_secret(), "s3cret");
        assert_eq!(loaded.admin.api_key.unwrap().expose_secret(), "k3y");
        // (none set: still loads)
        let plain = ServerConfig::default_config("vpn.example.com");
        let loaded: ServerConfig = toml::from_str(&plain.to_toml().unwrap()).unwrap();
        assert!(loaded.admin.api_key.is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_saved_config_with_a_secret_is_never_readable_by_all() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut config = ServerConfig::default_config("vpn.example.com");
        // (new: 0640 for the corevpn group, else 0644 without a secret)
        config.save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        // (whether this user can give a file the corevpn group)
        let can_give = group_named("corevpn").is_some_and(|g| {
            tempfile::tempfile()
                .and_then(|f| std::os::unix::fs::fchown(&f, None, Some(g)))
                .is_ok()
        });
        assert_eq!(mode, if can_give { 0o640 } else { 0o644 });
        // (an audit sink may hold credentials)
        let mut sink = config.clone();
        assert!(!sink.holds_secrets());
        sink.audit.sinks = vec![
            toml::from_str::<AuditSinkConfig>(
                "type = \"aws_cloudwatch\"\nregion = \"us-east-1\"\nlog_group = \"g\"\n",
            )
            .unwrap(),
        ];
        assert!(sink.holds_secrets());
        // (an old 0644 kept without a secret, not with one)
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        config.save(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        config.admin.api_key = Some(SecretString::new("k".into()));
        if can_give {
            config.save(&path).unwrap();
        } else {
            // (no corevpn group it can give the services: refused, unchanged)
            assert!(config.save(&path).is_err());
            assert!(!std::fs::read_to_string(&path).unwrap().contains("api_key"));
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
            config.save(&path).unwrap();
        }
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
        let loaded: ServerConfig =
            toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(loaded.admin.api_key.is_some());
        // (no staged file left behind)
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("corevpn-tmp"))
            .collect();
        assert!(left.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_world_readable_config_with_no_group_is_not_given_a_secret() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("config.toml");
        let staged = dir.path().join("config.toml.staged");
        std::fs::write(&existing, "").unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut config = ServerConfig::default_config("vpn.example.com");
        assert!(config.write_staged(&existing, &staged, None).is_ok());
        config.admin.api_key = Some(SecretString::new("k".into()));
        assert!(config.write_staged(&existing, &staged, None).is_err());
        assert!(!staged.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_group_move_not_permitted_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("config.toml");
        let staged = dir.path().join("config.toml.staged");
        std::fs::write(&existing, "").unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut config = ServerConfig::default_config("vpn.example.com");
        config.admin.api_key = Some(SecretString::new("k".into()));
        // (root's group, which a user cannot give a file: the services,
        // reading it as others, would lose it)
        assert!(config.write_staged(&existing, &staged, Some(0)).is_err());
        assert!(!staged.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_new_secret_config_the_group_cannot_be_given_is_refused_and_removed() {
        use std::os::unix::fs::PermissionsExt;
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("config.toml.staged");
        let mut config = ServerConfig::default_config("vpn.example.com");
        let none = dir.path().join("config.toml");
        // (no secret: readable by all instead)
        config.write_staged(&none, &staged, Some(0)).unwrap();
        let mode = std::fs::metadata(&staged).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        config.admin.api_key = Some(SecretString::new("k".into()));
        assert!(config.write_staged(&none, &staged, Some(0)).is_err());
        assert!(!staged.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_config_in_a_closed_directory_is_saved_in_place() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        let mut config = ServerConfig::default_config("vpn.example.com");
        let saved = config.save(&path);
        // (with a secret, never in place while readable by all)
        config.admin.api_key = Some(SecretString::new("k".into()));
        let refused = config.save(&path);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        if nix::unistd::geteuid().is_root() {
            return;
        }
        saved.unwrap();
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("vpn.example.com")
        );
        assert!(refused.is_err());
        assert!(!std::fs::read_to_string(&path).unwrap().contains("api_key"));
        // (an old text longer than a padding chunk: exactly the new one left)
        let config = ServerConfig::default_config("vpn.example.com");
        std::fs::write(&path, "#".repeat(20_000)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        let saved = config.save(&path);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        saved.unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            config.to_toml().unwrap()
        );
    }

    #[test]
    fn an_env_key_in_use_for_another_data_directory_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let old = dir.path().join("old");
        let new = dir.path().join("new");
        let key = dir.path().join("ca").join("ca.key");
        std::fs::create_dir_all(key.parent().unwrap()).unwrap();
        std::fs::write(
            &config,
            format!("[server]\ndata_dir = \"{}\"\n", old.display()),
        )
        .unwrap();
        // (not there yet: nobody's)
        assert!(ServerConfig::check_env_ca_key_for_new_pki(&config, &new, &key, None).is_ok());
        std::fs::write(&key, "k").unwrap();
        // (there, but not the key that config uses: not theirs)
        assert!(ServerConfig::check_env_ca_key_for_new_pki(&config, &new, &key, None).is_ok());
        std::fs::write(
            &config,
            format!(
                "[server]\ndata_dir = \"{}\"\n[security]\nca_key = \"{}\"\n",
                old.display(),
                key.display()
            ),
        )
        .unwrap();
        assert!(ServerConfig::check_env_ca_key_for_new_pki(&config, &new, &key, None).is_err());
        // (or named by its environment file)
        std::fs::write(
            &config,
            format!("[server]\ndata_dir = \"{}\"\n", old.display()),
        )
        .unwrap();
        assert!(
            ServerConfig::check_env_ca_key_for_new_pki(&config, &new, &key, Some(&key)).is_err()
        );
        // (inside the new data directory, but the replaced config's key:
        // refused all the same)
        let inside = new.join("ca.key");
        std::fs::create_dir_all(&new).unwrap();
        std::fs::write(&inside, "k").unwrap();
        std::fs::write(
            &config,
            format!(
                "[server]\ndata_dir = \"{}\"\n[security]\nca_key = \"{}\"\n",
                old.display(),
                inside.display()
            ),
        )
        .unwrap();
        assert!(ServerConfig::check_env_ca_key_for_new_pki(&config, &new, &inside, None).is_err());
        // (the same data directory set up again: its own key)
        assert!(ServerConfig::check_env_ca_key_for_new_pki(&config, &old, &key, None).is_ok());
        // (one in the new data directory the replaced config does not use:
        // nobody else's)
        std::fs::write(
            &config,
            format!("[server]\ndata_dir = \"{}\"\n", old.display()),
        )
        .unwrap();
        assert!(ServerConfig::check_env_ca_key_for_new_pki(&config, &new, &inside, None).is_ok());
        // (no config: none to keep)
        let none = dir.path().join("none.toml");
        assert!(ServerConfig::check_env_ca_key_for_new_pki(&none, &new, &key, None).is_ok());
    }

    #[test]
    fn test_default_config() {
        let config = ServerConfig::default_config("vpn.example.com");

        assert_eq!(config.server.public_host, "vpn.example.com");
        assert_eq!(config.network.subnet, "10.8.0.0/24");
        assert!(config.security.tls_auth);
    }

    #[test]
    fn test_config_validation() {
        let mut config = ServerConfig::default_config("vpn.example.com");
        assert!(config.validate().is_ok());

        config.server.public_host = String::new();
        assert!(config.validate().is_err());
    }

    #[test]
    fn test_rejects_128_bit_data_cipher() {
        let mut config = ServerConfig::default_config("vpn.example.com");
        config.security.cipher = "aes-128-gcm".into();
        assert!(config.validate().is_err());
        config.security.cipher = "aes-256-gcm".into();
        assert!(config.validate().is_ok());
    }
}

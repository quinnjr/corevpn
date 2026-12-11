# CoreVPN Packaging

This directory contains packaging files for various Linux distributions.

## Supported Distributions

| Distribution | Init System | Package Format | Build Tool |
|--------------|-------------|----------------|------------|
| Debian/Ubuntu | systemd | .deb | dpkg-buildpackage |
| RHEL/Fedora/CentOS | systemd | .rpm | rpmbuild |
| Alpine Linux | OpenRC | .apk | abuild |
| Arch Linux | systemd | .pkg.tar.zst | makepkg |

## Quick Build

Use the Makefile from the project root:

```bash
# Build all packages
make packages

# Build individual packages
make deb      # Debian/Ubuntu
make rpm      # RHEL/Fedora/CentOS
make alpine   # Alpine Linux
make arch     # Arch Linux
```

## Directory Structure

```
packaging/
├── alpine/           # Alpine Linux APKBUILD and support files
├── archlinux/        # Arch Linux PKGBUILD and support files
├── config/           # Default configuration files
├── debian/           # Debian packaging files
├── openrc/           # OpenRC init scripts (Alpine, Gentoo)
├── rpm/              # RPM spec file
├── scripts/          # Build scripts
└── systemd/          # systemd unit files
```

## Building Packages

### Debian/Ubuntu

Requirements:
- `devscripts`
- `build-essential`
- `cargo` and `rust`

```bash
# Install build dependencies
sudo apt-get install devscripts build-essential cargo

# Build packages
make deb

# Or manually
./packaging/scripts/build-deb.sh
```

### RHEL/Fedora/CentOS

Requirements:
- `rpm-build`
- `cargo` and `rust`

```bash
# Install build dependencies
sudo dnf install rpm-build cargo rust

# Build packages
make rpm

# Or manually
./packaging/scripts/build-rpm.sh
```

### Alpine Linux

Requirements:
- `alpine-sdk`
- `cargo` and `rust`

```bash
# Install build dependencies
apk add alpine-sdk cargo rust

# Set up abuild
abuild-keygen -a -i

# Build packages
make alpine

# Or manually
./packaging/scripts/build-alpine.sh
cd build/alpine
abuild checksum
abuild -r
```

### Arch Linux

Requirements:
- `base-devel`
- `cargo` and `rust`

```bash
# Install build dependencies
pacman -S base-devel cargo rust

# Build packages
make arch

# Or manually
./packaging/scripts/build-arch.sh
cd build/archlinux
updpkgsums
makepkg -si
```

## Service Management

### systemd (Debian, RHEL, Arch)

```bash
# Enable and start the server
sudo systemctl enable --now corevpn-server

# Start the web admin interface
sudo systemctl enable --now corevpn-web

# View logs
journalctl -u corevpn-server -f
```

### OpenRC (Alpine)

```bash
# Enable and start the server
sudo rc-update add corevpn-server default
sudo rc-service corevpn-server start

# Start the web admin interface
sudo rc-update add corevpn-web default
sudo rc-service corevpn-web start

# View logs
tail -f /var/log/corevpn/server.log
```

## Ghost Mode

To run CoreVPN with zero connection logging (ghost mode):

**Any init system:** add to config.toml:
```toml
[logging]
connection_mode = "none"
```

**systemd:** or run the server with `--ghost` through a drop-in
(`sudo systemctl edit corevpn-server`):
```
[Service]
ExecStart=
ExecStart=/usr/bin/corevpn-server run --ghost --config /etc/corevpn/config.toml
```

**OpenRC:**
Edit `/etc/conf.d/corevpn-server`:
```
COREVPN_GHOST_MODE="yes"
```

## Configuration Files

| File | Description |
|------|-------------|
| `/etc/corevpn/config.toml` | Main configuration |
| `/etc/corevpn/environment` | Environment variables (secrets) |

## Data Directories

| Directory | Description |
|-----------|-------------|
| `/var/lib/corevpn` | VPN server state: certificates, `ta.key` (user `corevpn`) |
| `/var/lib/corevpn-ca` | CA private keys, readable only by the web UI's user `corevpn-web` (mode 0700) |
| `/var/lib/corevpn-revocation` | Revocation lists, written by `corevpn-web`, read by the server |
| `/var/log/corevpn` | VPN server log files |
| `/var/log/corevpn-web` | Web UI log files |
| `/run/corevpn` | VPN server runtime files |

Under OpenRC each service's PID file is `/run/<service>.pid` (e.g.
`/run/corevpn-server.pid`, `/run/corevpn-web.office.pid`), which only root
can write.

Back up `/var/lib/corevpn`, `/var/lib/corevpn-ca` and
`/var/lib/corevpn-revocation` together: the CA key and the revocation list
no longer live in the data directory.

## Security Notes

1. The `environment` file should be mode 0600 (owner-only read)
2. Set `COREVPN_ADMIN_PASSWORD` for web admin access, and
   `COREVPN_WEB_CSRF_KEY` (a random secret, 32 bytes or more, e.g. from
   `openssl rand -base64 32`) for the web UI's form key: unset, the key comes
   from the password, and a captured page can test guesses at it
3. TLS certificates are stored in `/var/lib/corevpn/`; the CA private key in
   `/var/lib/corevpn-ca/`, out of the VPN server's reach: the web UI runs as
   its own user, `corevpn-web`, the only one that can issue certificates
4. By default, the web interface listens on 127.0.0.1:8080 (use a reverse proxy for external access, and set `COREVPN_WEB_TRUSTED_PROXIES` to it, so failed sign-ins slow only the client that made them; the proxy must add the client to `X-Forwarded-For` itself, e.g. nginx `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`, never only pass on the client's own; a `Forwarded` header is not read; trust `127.0.0.1` only where nothing but the proxy reaches the web UI from it, as every local process and SSH-tunnel user would be trusted too, else have the proxy connect from an address of its own, e.g. nginx `proxy_bind 127.0.0.2;`)

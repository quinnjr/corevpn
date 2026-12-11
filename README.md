<p align="center">
  <img src="https://raw.githubusercontent.com/quinnjr/corevpn/main/.github/assets/logo.svg" alt="CoreVPN" width="400">
</p>

<h1 align="center">CoreVPN</h1>

<p align="center">
  <strong>Secure OpenVPN-compatible VPN server with OAuth2/SAML support and ghost mode</strong>
</p>

<p align="center">
  <a href="https://github.com/quinnjr/corevpn/actions/workflows/ci.yml"><img src="https://github.com/quinnjr/corevpn/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/quinnjr/corevpn/actions/workflows/security.yml"><img src="https://github.com/quinnjr/corevpn/actions/workflows/security.yml/badge.svg" alt="Security"></a>
  <a href="https://github.com/quinnjr/corevpn/releases"><img src="https://img.shields.io/github/v/release/quinnjr/corevpn" alt="Release"></a>
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg" alt="License"></a>
  <a href="https://github.com/quinnjr/corevpn/stargazers"><img src="https://img.shields.io/github/stars/quinnjr/corevpn" alt="Stars"></a>
</p>

<p align="center">
  <a href="#features">Features</a> •
  <a href="#quick-start">Quick Start</a> •
  <a href="#ghost-mode-">Ghost Mode</a> •
  <a href="#installation">Installation</a> •
  <a href="#configuration">Configuration</a> •
  <a href="#documentation">Documentation</a>
</p>

---

## Features

| Feature | CoreVPN | OpenVPN |
|---------|:-------:|:-------:|
| OpenVPN Protocol Compatible | ✅ | ✅ |
| TLS 1.3 | ✅ | ❌ |
| Post-Quantum Only (ML-KEM, ML-DSA) | ✅ | ❌ |
| ChaCha20-Poly1305 | ✅ | ✅ |
| OAuth2/OIDC Authentication | ✅ | ❌ |
| SAML Authentication | ✅ | ❌ |
| Ghost Mode (Zero Logging) | ✅ | ❌ |
| IP Anonymization | ✅ | ❌ |
| Web Admin UI | ✅ | ❌ |
| Desktop GUI Client | ✅ | ❌ |
| Kubernetes/Helm | ✅ | ⚠️ |
| Written in Rust | ✅ | ❌ |
| Memory Safe | ✅ | ❌ |

### Highlights

- 🔐 **OpenVPN Protocol Compatibility** — Works with existing OpenVPN clients
- 🔑 **Modern Authentication** — OAuth2, OIDC, SAML with Google, Microsoft, Okta support
- 👻 **Ghost Mode** — Zero connection logging for privacy-focused deployments
- 🔒 **Post-Quantum Security** — TLS 1.3 with ML-KEM key exchange only, ML-DSA certificates, AES-256-GCM / ChaCha20-Poly1305
- 🌐 **Web Admin Interface** — Issue client configs and revoke clients by name
- 🖥️ **Desktop Client** — Native GUI built with OpenKit
- 🐳 **Container Ready** — Docker, Kubernetes, Helm charts included
- 📦 **Easy Deployment** — DEB, RPM, systemd, OpenRC packages

## Post-Quantum Cryptography

CoreVPN accepts only post-quantum key exchange, on the VPN control channel and on the OAuth callback endpoint:

| Layer | Accepted |
|-------|----------|
| TLS version | 1.3 only |
| Key exchange | `X25519MLKEM768`, `SecP256r1MLKEM768`, `MLKEM1024`, `MLKEM768` (classical-only groups are refused) |
| TLS cipher suites | `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` |
| Data channel | `AES-256-GCM`, `CHACHA20-POLY1305` |
| Certificates | ML-DSA-65 for everything newly issued; ML-DSA-44/87 and Ed25519 are also accepted |

Requirements and migration:

- **Clients** need OpenSSL 3.5+ (e.g. OpenVPN 2.6+ built against it). Generated `.ovpn` files set `tls-groups`, `tls-ciphersuites` and `data-ciphers` to match; older OpenSSL rejects those group names, so the client fails at startup instead of falling back to a classical connection.
- **Client certificates are required**, must chain to the server's CA, must not be expired, and identify the user (Common Name). The server never checked client certificates before, so **expired client certificates must be reissued** (`corevpn-server client --user <name>`).
- **Revocation:** `corevpn-server revoke --user <name>` (or the revoke form on the web UI's Clients page) refuses every certificate issued to that name so far and disconnects that client's connected sessions within a few seconds; a config generated afterwards is valid. TLS session resumption is disabled, so every connection re-checks the certificate. The list's location is `security.revocation_list` (or the `COREVPN_REVOCATION_LIST` environment variable); on Kubernetes, enable `revocation.persistence` in the Helm chart or the `components/revocation` kustomize component, since the PKI volume is read-only.
- **CA key isolation:** the VPN server never needs the CA private key, and warns at startup if it can read it. Its location is `security.ca_key` (or `COREVPN_CA_KEY`). The packages keep it in `/var/lib/corevpn-ca`, which only the web UI's own `corevpn-web` user can open (upgrades move it there); Helm and the Kubernetes manifests leave it out of the server pod; Docker Compose keeps it in a volume the VPN server never mounts (only the web UI and the one-shot key-moving and setup or admin containers do). Run `corevpn-server client` as root, `corevpn-web` or in the web pod.
- **Existing Ed25519 PKI** keeps working: existing unexpired client configs still connect, and a pre-migration CA still issues new certificates (ML-DSA keys, Ed25519 CA signature). To become fully post-quantum, run `corevpn-server setup` into a new data directory (create it first, owned by the server's user, e.g. `install -d -o corevpn -g corevpn -m 0750 /var/lib/corevpn-pq`, so the files setup writes there are that user's; on a packaged host, with `COREVPN_CA_KEY=/var/lib/corevpn-ca/<name>.key` so the new CA key stays out of the server's reach, and `COREVPN_REVOCATION_LIST=/var/lib/corevpn-revocation/<name>.json` where the web UI can write it, set both in `/etc/corevpn/environment` and for setup, which refuses a CA key still in use for the old data directory) and reissue client configs. Ed25519 acceptance will be removed in a future release.
- **OAuth sign-in** needs a browser with `X25519MLKEM768` support (Chrome 131+, Firefox 132+, Safari 26+).
- ML-KEM and ML-DSA come from [AWS-LC](https://github.com/aws/aws-lc) via `aws-lc-rs`; AWS-LC also has a FIPS 140-3 validated build, which CoreVPN does not use (the `fips` features of `aws-lc-rs` and `rustls` are off). Outbound HTTPS to identity providers prefers ML-KEM but falls back to classical key exchange, so providers without post-quantum support still work.

## Quick Start

### Docker Compose

Builds the image from this checkout (a Rust release build: the first run
takes a while).

```bash
git clone https://github.com/quinnjr/corevpn.git && cd corevpn/deploy

# The web UI's admin password, kept in deploy/.env (mode 0600), which
# Compose reads on every run: read it there when you sign in, never printed
(umask 077; printf 'COREVPN_ADMIN_PASSWORD=%s\n' "$(openssl rand -base64 32)" > .env)

# Once: create the config and PKI (asks for the server's address), with
# the CA key in a volume only the web UI mounts
docker compose run --rm corevpn-setup

# The VPN server, and the web UI that issues client configs: the server
# never gets the admin password or the CA key
docker compose up -d
```

Then open http://localhost:8080 (user `admin`), on that host only: from
elsewhere, use an SSH tunnel (`ssh -L 8080:localhost:8080 host`) or a TLS
proxy, as the web UI speaks plain HTTP. A bare `docker run` of the
image has no config or PKI to start from: use Compose, or mount a config
and data directory that `setup` prepared.

### One-Line Install (Linux)

```bash
curl -sSL https://get.corevpn.io | sudo bash
```

### Helm (Kubernetes)

```bash
helm repo add corevpn https://charts.corevpn.io
helm install corevpn corevpn/corevpn \
  --namespace corevpn --create-namespace \
  --set server.publicHost=vpn.example.com
```

## Ghost Mode 👻

For deployments requiring **absolute privacy**, CoreVPN offers ghost mode — complete elimination of all connection logging:

```bash
# Enable via CLI
corevpn-server run --ghost

# Or via config
echo '[logging]
connection_mode = "none"' >> /etc/corevpn/config.toml
```

**What Ghost Mode disables:**
- ❌ No connection timestamps
- ❌ No client IP addresses
- ❌ No usernames or identifiers
- ❌ No session durations
- ❌ No transfer statistics
- ❌ No authentication logs
- ✅ Complete ephemeral operation

## Installation

### Package Managers

```bash
# Debian/Ubuntu
curl -fsSL https://pkg.corevpn.io/gpg | sudo gpg --dearmor -o /usr/share/keyrings/corevpn.gpg
echo "deb [signed-by=/usr/share/keyrings/corevpn.gpg] https://pkg.corevpn.io/apt stable main" | sudo tee /etc/apt/sources.list.d/corevpn.list
sudo apt update && sudo apt install corevpn-server

# RHEL/Fedora/CentOS
sudo dnf config-manager --add-repo https://pkg.corevpn.io/rpm/corevpn.repo
sudo dnf install corevpn-server

# Alpine
sudo apk add --repository https://pkg.corevpn.io/alpine corevpn-server
```

### From Source

```bash
# Prerequisites: Rust 1.100+
git clone https://github.com/quinnjr/corevpn.git
cd corevpn

# Build
cargo build --release

# Install
sudo make install        # systemd
sudo make install-openrc # OpenRC
```

### Docker Compose

```bash
git clone https://github.com/quinnjr/corevpn.git
cd corevpn/deploy

# Standard deployment: the web UI's admin password, kept in .env (mode
# 0600), which the web UI refuses to start without; create the PKI once
# (the CA key goes in a volume only the web UI mounts), then start
(umask 077; printf 'COREVPN_ADMIN_PASSWORD=%s\n' "$(openssl rand -base64 32)" > .env)
docker compose run --rm corevpn-setup
docker compose up -d

# Ghost mode (no web UI: create the PKI and issue clients with the
# corevpn-admin service, the only one with the CA key; see the file)
docker compose -f docker-compose.ghost.yaml run --rm corevpn-admin
docker compose -f docker-compose.ghost.yaml up -d
```

## Configuration

### Minimal Configuration

```toml
# /etc/corevpn/config.toml
[server]
public_host = "vpn.example.com"

[network]
subnet = "10.8.0.0/24"
```

### Full Configuration Example

```toml
[server]
listen_addr = "0.0.0.0:1194"
public_host = "vpn.example.com"
protocol = "udp"
max_clients = 100
data_dir = "/var/lib/corevpn"

[network]
subnet = "10.8.0.0/24"
dns = ["1.1.1.1", "1.0.0.1"]
redirect_gateway = true
mtu = 1420

[security]
cipher = "chacha20-poly1305"
tls_min_version = "1.3"
tls_auth = true
client_cert_lifetime_days = 90

[logging]
level = "info"
connection_mode = "memory"  # none | memory | file | database

[logging.anonymization]
hash_client_ips = true
round_timestamps = true

# OAuth2/SSO (optional)
[oauth]
enabled = true
provider = "google"
client_id = "your-client-id"
client_secret = "your-client-secret"
allowed_domains = ["yourcompany.com"]

# OAuth callback port (default: 9000)
oauth_port = 9000

# External URL for OAuth callbacks (optional).
# Use when behind a reverse proxy or when the public URL
# differs from the server's listen address.
# If not set, defaults to https://<public_host>:<oauth_port>
# external_url = "https://vpn.example.com"
```

## Authentication

### OAuth2/OIDC Providers

| Provider | Configuration |
|----------|--------------|
| Google | `provider = "google"` |
| Microsoft/Azure AD | `provider = "microsoft"`, `tenant_id = "..."` |
| Okta | `provider = "okta"`, `domain = "your-org.okta.com"` |
| Generic OIDC | `provider = "generic"`, `issuer_url = "..."` |

OAuth uses HTTPS redirect URIs by default, which is required by providers like Google.
Set `external_url` in the `[oauth]` config section if your server is behind a reverse proxy
or load balancer.

### Certificate-Based

Standard OpenVPN certificate authentication works out of the box:

```bash
# Generate client config
corevpn-server client --user alice --email alice@example.com --output alice.ovpn
```

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     Client Applications                      │
│    ┌──────────┐    ┌──────────┐    ┌──────────────────┐    │
│    │ OpenVPN  │    │ CoreVPN  │    │ CoreVPN Desktop  │    │
│    │ Clients  │    │   CLI    │    │   (OpenKit UI)   │    │
│    └──────────┘    └──────────┘    └──────────────────┘    │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                      CoreVPN Server                          │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐  │
│  │  Protocol   │  │    Auth     │  │      Logging        │  │
│  │  (OpenVPN)  │  │ OAuth/SAML  │  │ Ghost/File/Database │  │
│  └─────────────┘  └─────────────┘  └─────────────────────┘  │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐  │
│  │   Crypto    │  │   Config    │  │      Web UI         │  │
│  │  TLS 1.3    │  │  Generator  │  │   (Admin Panel)     │  │
│  └─────────────┘  └─────────────┘  └─────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                      Network Layer                           │
│              TUN/TAP • IP Routing • NAT/Masquerade          │
└─────────────────────────────────────────────────────────────┘
```

## Crate Structure

| Crate | Description |
|-------|-------------|
| `corevpn-server` | Main server binary with web UI |
| `corevpn-cli` | Command-line VPN client |
| `corevpn-ui` | Desktop GUI client (OpenKit) |
| `corevpn-core` | Core VPN session and network logic |
| `corevpn-protocol` | OpenVPN protocol implementation |
| `corevpn-crypto` | Cryptographic primitives (TLS, ciphers, keys) |
| `corevpn-auth` | OAuth2/OIDC/SAML authentication |
| `corevpn-config` | Configuration and .ovpn generation |

## Privacy & Anonymization

| Feature | Description |
|---------|-------------|
| **Ghost Mode** | Complete disable of all connection logging |
| **IP Hashing** | HMAC-SHA256 with daily rotating salt |
| **IP Truncation** | Reduce precision to /24 (IPv4) or /48 (IPv6) |
| **Username Hashing** | Store only irreversible hashed identifiers |
| **Timestamp Rounding** | Round to nearest hour |
| **Transfer Bucketing** | Aggregate stats into size buckets |
| **Secure Deletion** | 3-pass overwrite before file deletion |

## Building

```bash
# Development build
cargo build

# Release build (optimized)
cargo build --release

# Run tests
cargo test --workspace

# Lint
cargo clippy -- -D warnings

# Format
cargo fmt

# Build packages
make deb    # Debian/Ubuntu .deb
make rpm    # RHEL/Fedora .rpm
```

## Documentation

- 📖 [Configuration Reference](https://github.com/quinnjr/corevpn/wiki/Configuration)
- 🚀 [Deployment Guide](https://github.com/quinnjr/corevpn/wiki/Deployment)
- 🔐 [Security Best Practices](SECURITY.md)
- 🤝 [Contributing Guidelines](CONTRIBUTING.md)
- 📋 [Changelog](https://github.com/quinnjr/corevpn/releases)

## Support

- 💬 [GitHub Discussions](https://github.com/quinnjr/corevpn/discussions)
- 🐛 [Issue Tracker](https://github.com/quinnjr/corevpn/issues)
- 📧 Email: quinn.josephr@protonmail.com

## License

Licensed under either of:

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.

## Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## Security

For security vulnerabilities, please see [SECURITY.md](SECURITY.md) or email quinn.josephr@protonmail.com.

---

<p align="center">
  Made with ❤️ by <a href="https://github.com/quinnjr">Joseph R. Quinn</a>
</p>

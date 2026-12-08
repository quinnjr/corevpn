#!/bin/bash
# Install CoreVPN from source
# Usage: ./install.sh [--prefix /usr/local] [--systemd] [--openrc]
set -e

PREFIX="/usr/local"
INSTALL_SYSTEMD=false
INSTALL_OPENRC=false
DATA_DIR="/var/lib/corevpn"
CONFIG_DIR="/etc/corevpn"
LOG_DIR="/var/log/corevpn"

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --prefix)
            PREFIX="$2"
            shift 2
            ;;
        --systemd)
            INSTALL_SYSTEMD=true
            shift
            ;;
        --openrc)
            INSTALL_OPENRC=true
            shift
            ;;
        --help)
            echo "Usage: $0 [options]"
            echo ""
            echo "Options:"
            echo "  --prefix DIR    Installation prefix (default: /usr/local)"
            echo "  --systemd       Install systemd service units"
            echo "  --openrc        Install OpenRC init scripts"
            echo "  --help          Show this help"
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

echo "=== Installing CoreVPN ==="
echo "Prefix: ${PREFIX}"
echo "Systemd: ${INSTALL_SYSTEMD}"
echo "OpenRC: ${INSTALL_OPENRC}"

# Check for root
if [[ $EUID -ne 0 ]]; then
    echo "This script must be run as root"
    exit 1
fi

# Build if needed
if [[ ! -f "${PROJECT_ROOT}/target/release/corevpn-server" ]]; then
    echo "Building release binaries..."
    cd "${PROJECT_ROOT}"
    cargo build --release --locked
fi

# Create user and group
echo "Creating corevpn user and group..."
if ! getent group corevpn >/dev/null; then
    groupadd --system corevpn
fi

if ! getent passwd corevpn >/dev/null; then
    useradd --system --gid corevpn --home "${DATA_DIR}" \
            --shell /usr/sbin/nologin --comment "CoreVPN Server" corevpn
fi

# The web UI's own user: only it can read the CA private key
if ! getent passwd corevpn-web >/dev/null; then
    useradd --system --gid corevpn --home "${DATA_DIR}" \
            --shell /usr/sbin/nologin --comment "CoreVPN Web Admin" corevpn-web
fi

# Install binaries
echo "Installing binaries..."
install -d -m 0755 "${PREFIX}/bin"
install -m 0755 "${PROJECT_ROOT}/target/release/corevpn-server" "${PREFIX}/bin/"
# (the CLI client, the corevpn-cli crate's `corevpn`, if it was built:
# installed as corevpn-cli, as the packages do; said when it is not)
if [ -f "${PROJECT_ROOT}/target/release/corevpn" ]; then
    install -m 0755 "${PROJECT_ROOT}/target/release/corevpn" "${PREFIX}/bin/corevpn-cli"
else
    echo "Note: the CLI client (target/release/corevpn) was not built: corevpn-cli not installed" >&2
fi

# Create directories
echo "Creating directories..."
install -d -m 0750 -o corevpn -g corevpn "${DATA_DIR}"
install -d -m 0750 -o corevpn -g corevpn "${LOG_DIR}"
install -d -m 0750 -o root -g corevpn "${CONFIG_DIR}"

# Install configuration
echo "Installing configuration..."
if [[ ! -f "${CONFIG_DIR}/config.toml" ]]; then
    install -m 0640 -o root -g corevpn \
        "${PROJECT_ROOT}/packaging/config/config.toml.example" \
        "${CONFIG_DIR}/config.toml"
fi

if [[ ! -f "${CONFIG_DIR}/environment" ]]; then
    install -m 0600 -o root -g root \
        "${PROJECT_ROOT}/packaging/config/environment.example" \
        "${CONFIG_DIR}/environment"
fi

install -D -m 0755 "${PROJECT_ROOT}/packaging/scripts/isolate-ca-key.sh" "${PREFIX}/lib/corevpn/isolate-ca-key"

# Install systemd units
if [[ "${INSTALL_SYSTEMD}" == "true" ]]; then
    echo "Installing systemd units..."
    install -d -m 0755 /lib/systemd/system
    install -m 0644 "${PROJECT_ROOT}/packaging/systemd/corevpn-server.service" /lib/systemd/system/
    install -m 0644 "${PROJECT_ROOT}/packaging/systemd/corevpn-server@.service" /lib/systemd/system/
    install -m 0644 "${PROJECT_ROOT}/packaging/systemd/corevpn-web.service" /lib/systemd/system/

    # Update binary path if prefix is not /usr
    if [[ "${PREFIX}" != "/usr" ]]; then
        sed -i "s|/usr/bin/corevpn-server|${PREFIX}/bin/corevpn-server|g" \
            /lib/systemd/system/corevpn-server.service \
            /lib/systemd/system/corevpn-server@.service \
            /lib/systemd/system/corevpn-web.service
    fi

    systemctl daemon-reload
    echo "  Installed: corevpn-server.service"
    echo "  Installed: corevpn-server@.service"
    echo "  Installed: corevpn-web.service"
fi

# Install OpenRC scripts
if [[ "${INSTALL_OPENRC}" == "true" ]]; then
    echo "Installing OpenRC scripts..."
    install -d -m 0755 /etc/init.d
    install -d -m 0755 /etc/conf.d

    # (OpenRC 0.45 or later gives the server its network capabilities;
    # the server script refuses to start under an older one)
    openrc_version="$(openrc --version 2>/dev/null \
        | awk '{ for (i = 1; i <= NF; i++) { if ($i ~ /^[0-9]+\.[0-9]+/) { print $i; exit } } }')"
    if [[ -n "${openrc_version}" ]]; then
        openrc_major="${openrc_version%%.*}"
        openrc_minor="${openrc_version#*.}"
        openrc_minor="${openrc_minor%%[!0-9]*}"
        if [[ "${openrc_major}" -eq 0 && "${openrc_minor:-0}" -lt 45 ]]; then
            echo "  Warning: OpenRC ${openrc_version} is older than 0.45, which first gives" \
                "the server its network capabilities: upgrade OpenRC before starting it"
        fi
    fi
    install -m 0755 "${PROJECT_ROOT}/packaging/openrc/corevpn-server" /etc/init.d/
    install -m 0755 "${PROJECT_ROOT}/packaging/openrc/corevpn-web" /etc/init.d/
    # (an existing one is the admin's, and isolate-ca-key may have renamed
    # the CA key or revocation list in it: kept)
    for confd in corevpn-server corevpn-web; do
        if [[ ! -e "/etc/conf.d/${confd}" ]]; then
            install -m 0644 "${PROJECT_ROOT}/packaging/openrc/conf.d/${confd}" /etc/conf.d/
        fi
    done

    # Update binary path if prefix is not /usr
    if [[ "${PREFIX}" != "/usr" ]]; then
        sed -i "s|/usr/bin/corevpn-server|${PREFIX}/bin/corevpn-server|g" \
            /etc/init.d/corevpn-server /etc/init.d/corevpn-web
    fi

    echo "  Installed: /etc/init.d/corevpn-server"
    echo "  Installed: /etc/init.d/corevpn-web"
fi

# Keep the CA private key where only the web UI's user can open it, out of
# the VPN server's reach, for the main config and each instance (moves a
# key from an older install; idempotent). Run once the units and scripts
# above are in place, so a web UI it pauses comes back with the new one.
if [[ "${INSTALL_SYSTEMD}" == "true" || "${INSTALL_OPENRC}" == "true" ]]; then
    # (a web UI it pauses is started after the servers restart below, once)
    COREVPN_WEB_RESTART_NEXT=1 "${PREFIX}/lib/corevpn/isolate-ca-key" || true
else
    "${PREFIX}/lib/corevpn/isolate-ca-key" || true
fi
if [[ "${INSTALL_SYSTEMD}" == "true" || "${INSTALL_OPENRC}" == "true" ]]; then
    # Running services restart with the new units or scripts: the web UI as
    # its own user (it alone reads the moved CA key), the servers to follow
    # the revocation list's new place
    # (not a held server, e.g. one that cannot read its ta.key, which would
    # not start again; and none, nor the web UI, after an environment file
    # was refused: isolate-ca-key said how to fix it)
    "${PREFIX}/lib/corevpn/isolate-ca-key" --restart-running || true
else
    echo "If CoreVPN is running, restart its server(s) and web UI now: the CA key"
    echo "and revocation list may have moved, and a running server would keep"
    echo "watching the list's old place. The web UI must now run as corevpn-web"
    echo "(e.g. User=corevpn-web, Group=corevpn in its unit): only that user can"
    echo "read the moved CA key and write the revocation list"
fi

# Ensure TUN device
echo "Checking TUN device..."
if [[ ! -c /dev/net/tun ]]; then
    modprobe tun 2>/dev/null || true
fi

echo ""
echo "=== Installation complete ==="
echo ""
echo "Next steps:"
echo "  1. Edit ${CONFIG_DIR}/config.toml"
echo "     Set 'public_host' to your server's address"
echo ""
echo "  2. Initialize PKI:"
echo "     ${PREFIX}/bin/corevpn-server setup --data-dir ${DATA_DIR}"
echo ""
echo "  3. Set admin password:"
# (the password made now, never the command's text, and kept off the
# terminal, as the packages' hints do)
echo "     echo \"COREVPN_ADMIN_PASSWORD=\$(openssl rand -base64 32)\" | tee -a ${CONFIG_DIR}/environment >/dev/null"
echo ""
if [[ "${INSTALL_SYSTEMD}" == "true" ]]; then
    echo "  4. Start the server and the web UI:"
    echo "     systemctl enable --now corevpn-server corevpn-web"
elif [[ "${INSTALL_OPENRC}" == "true" ]]; then
    echo "  4. Start the server and the web UI:"
    echo "     rc-update add corevpn-server default && rc-update add corevpn-web default"
    echo "     rc-service corevpn-server start && rc-service corevpn-web start"
else
    echo "  4. Start the server and the web UI through your init system, the server"
    echo "     as root (it drops to the data directory's owner), the web UI as a user"
    echo "     of its own that can read the CA key, with COREVPN_ADMIN_PASSWORD set:"
    echo "     ${PREFIX}/bin/corevpn-server run --config ${CONFIG_DIR}/config.toml"
    echo "     ${PREFIX}/bin/corevpn-server web --config ${CONFIG_DIR}/config.toml"
fi
echo ""
echo "For ghost mode (no logging):"
echo "  ${PREFIX}/bin/corevpn-server run --ghost --config ${CONFIG_DIR}/config.toml"

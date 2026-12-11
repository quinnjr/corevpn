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
# (only what ${CONFIG_DIR}/environment lacks, or holds but the web UI refuses: appending a
# second password, as on an upgrade, would replace the one in use. Each
# read as the services read it: its last line, e.g. `export NAME=value`,
# indented, or quoted, an empty value unset; a published password, as an
# old hint's literal text, or a CSRF key secret under 32 bytes, blank, the
# password, or of under 8 different characters, to be replaced)
corevpn_env_read() {
    sed -n -E "s/^[[:space:]]*(export[[:space:]]+)?$1=//p" "$2" 2>/dev/null | tail -n 1 \
        | sed -E "s/[[:blank:]]+\$//; s/^\"(.*)\"\$/\\1/; s/^'(.*)'\$/\\1/"
}
# (under OpenRC, as its web UI takes it: from /etc/conf.d/corevpn-web,
# which wins, else ${CONFIG_DIR}/environment)
corevpn_also=""
corevpn_also_remove=""
if [[ "${INSTALL_OPENRC}" == "true" ]]; then
    corevpn_also=" or /etc/conf.d/corevpn-web"
    corevpn_also_remove=" and /etc/conf.d/corevpn-web"
fi
corevpn_env_value() {
    local corevpn_value=""
    if [[ "${INSTALL_OPENRC}" == "true" ]]; then
        corevpn_value=$(corevpn_env_read "$1" /etc/conf.d/corevpn-web)
    fi
    if [[ -z "${corevpn_value}" ]]; then
        corevpn_value=$(corevpn_env_read "$1" ${CONFIG_DIR}/environment)
    fi
    printf '%s\n' "${corevpn_value}"
}
# (whether it is valid UTF-8, as the web UI needs every value it reads:
# no overlong form, surrogate, or code point past U+10FFFF)
corevpn_utf8() {
    printf '%s' "$1" | od -An -v -tu1 | awk '
        { for (i = 1; i <= NF; i++) { b = $i + 0; if (need > 0) { if (b < lo || b > hi) { bad = 1 } need--; lo = 128; hi = 191 } else if (b < 128) { } else { lo = 128; hi = 191; if (b >= 194 && b <= 223) { need = 1 } else if (b >= 224 && b <= 239) { need = 2; if (b == 224) { lo = 160 } if (b == 237) { hi = 159 } } else if (b >= 240 && b <= 244) { need = 3; if (b == 240) { lo = 144 } if (b == 244) { hi = 143 } } else { bad = 1 } } } }
        END { exit (bad || need > 0) ? 1 : 0 }'
}
# (whether it holds a C1 control character, U+0080 to U+009F, e.g. a NEL:
# the web UI refuses a password with one, as with an ASCII one)
corevpn_c1() {
    printf '%s' "$1" | od -An -v -tu1 | awk '
        { for (i = 1; i <= NF; i++) { b = $i + 0; if (p == 194 && b >= 128 && b <= 159) { found = 1 } p = b } }
        END { exit found ? 0 : 1 }'
}
# (its different characters, as the web UI counts them: UTF-8 ones,
# whatever the locale, never bytes)
corevpn_distinct() {
    printf '%s' "$1" | od -An -v -tu1 | awk '
        { for (i = 1; i <= NF; i++) { if ($i < 128 || $i >= 192) { if (c != "") { seen[c] = 1 } c = $i } else { c = c "," $i } } }
        END { if (c != "") { seen[c] = 1 } n = 0; for (k in seen) { n++ } print n }'
}
corevpn_password=$(corevpn_env_value COREVPN_ADMIN_PASSWORD)
case "$(printf '%s' "${corevpn_password}" | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//' | tr '[:upper:]' '[:lower:]')" in
    '')
        corevpn_has_password=no
        ;;
    '$(openssl rand -base64 32)' | changeme | your-secure-password | your-password \
        | change_me_generate_secure_password | your_password_here | admin | password)
        corevpn_has_password=refused
        ;;
    *)
        corevpn_has_password=yes
        ;;
esac
# (a control character, e.g. a tab, or a line break's CR from a file
# edited on Windows: refused by the web UI as well)
if [ "${corevpn_has_password}" = yes ] \
    && { printf '%s' "${corevpn_password}" | LC_ALL=C grep -q '[[:cntrl:]]' \
        || corevpn_c1 "${corevpn_password}" \
        || ! corevpn_utf8 "${corevpn_password}"; }; then
    corevpn_has_password=refused
fi
corevpn_key=$(corevpn_env_value COREVPN_WEB_CSRF_KEY)
if [ -z "${corevpn_key}" ]; then
    corevpn_has_key=no
elif [ "$(printf '%s' "${corevpn_key}" | wc -c)" -lt 32 ] \
    || [ -z "$(printf '%s' "${corevpn_key}" | tr -d '[:space:]')" ] \
    || [ "${corevpn_key}" = "${corevpn_password}" ] \
    || [ "$(corevpn_distinct "${corevpn_key}")" -lt 8 ] \
    || ! corevpn_utf8 "${corevpn_key}"; then
    corevpn_has_key=refused
else
    corevpn_has_key=yes
fi
case "${corevpn_has_password}-${corevpn_has_key}" in
    no-no)
        echo "  3. Set the admin password and set the web UI's CSRF key secret in ${CONFIG_DIR}/environment:"
        echo "     { echo \"COREVPN_ADMIN_PASSWORD=\$(openssl rand -base64 32)\"; echo \"COREVPN_WEB_CSRF_KEY=\$(openssl rand -base64 32)\"; } | tee -a ${CONFIG_DIR}/environment >/dev/null"
        ;;
    no-refused)
        echo "  3. Set the admin password and replace the web UI's CSRF key secret (one the web UI refuses: under 32 bytes, blank, the password, of under 8 different characters, or not UTF-8) in ${CONFIG_DIR}/environment:"
        echo "     remove the COREVPN_WEB_CSRF_KEY lines from it${corevpn_also_remove}, then:"
        echo "     { echo \"COREVPN_ADMIN_PASSWORD=\$(openssl rand -base64 32)\"; echo \"COREVPN_WEB_CSRF_KEY=\$(openssl rand -base64 32)\"; } | tee -a ${CONFIG_DIR}/environment >/dev/null"
        ;;
    no-yes)
        echo "  3. Set the admin password in ${CONFIG_DIR}/environment:"
        echo "     echo \"COREVPN_ADMIN_PASSWORD=\$(openssl rand -base64 32)\" | tee -a ${CONFIG_DIR}/environment >/dev/null"
        ;;
    refused-no)
        echo "  3. Replace the admin password (one the web UI refuses: one this project published, holding a control character, or not UTF-8) and set the web UI's CSRF key secret in ${CONFIG_DIR}/environment:"
        echo "     remove the COREVPN_ADMIN_PASSWORD lines from it${corevpn_also_remove}, then:"
        echo "     { echo \"COREVPN_ADMIN_PASSWORD=\$(openssl rand -base64 32)\"; echo \"COREVPN_WEB_CSRF_KEY=\$(openssl rand -base64 32)\"; } | tee -a ${CONFIG_DIR}/environment >/dev/null"
        ;;
    refused-refused)
        echo "  3. Replace the admin password (one the web UI refuses: one this project published, holding a control character, or not UTF-8) and replace the web UI's CSRF key secret (one the web UI refuses: under 32 bytes, blank, the password, of under 8 different characters, or not UTF-8) in ${CONFIG_DIR}/environment:"
        echo "     remove the COREVPN_ADMIN_PASSWORD and COREVPN_WEB_CSRF_KEY lines from it${corevpn_also_remove}, then:"
        echo "     { echo \"COREVPN_ADMIN_PASSWORD=\$(openssl rand -base64 32)\"; echo \"COREVPN_WEB_CSRF_KEY=\$(openssl rand -base64 32)\"; } | tee -a ${CONFIG_DIR}/environment >/dev/null"
        ;;
    refused-yes)
        echo "  3. Replace the admin password (one the web UI refuses: one this project published, holding a control character, or not UTF-8) in ${CONFIG_DIR}/environment:"
        echo "     remove the COREVPN_ADMIN_PASSWORD lines from it${corevpn_also_remove}, then:"
        echo "     echo \"COREVPN_ADMIN_PASSWORD=\$(openssl rand -base64 32)\" | tee -a ${CONFIG_DIR}/environment >/dev/null"
        ;;
    yes-no)
        echo "  3. Set the web UI's CSRF key secret in ${CONFIG_DIR}/environment (the admin password already set is kept):"
        echo "     echo \"COREVPN_WEB_CSRF_KEY=\$(openssl rand -base64 32)\" | tee -a ${CONFIG_DIR}/environment >/dev/null"
        ;;
    yes-refused)
        echo "  3. Replace the web UI's CSRF key secret (one the web UI refuses: under 32 bytes, blank, the password, of under 8 different characters, or not UTF-8) in ${CONFIG_DIR}/environment (the admin password already set is kept):"
        echo "     remove the COREVPN_WEB_CSRF_KEY lines from it${corevpn_also_remove}, then:"
        echo "     echo \"COREVPN_WEB_CSRF_KEY=\$(openssl rand -base64 32)\" | tee -a ${CONFIG_DIR}/environment >/dev/null"
        ;;
    yes-yes)
        echo "  3. The admin password and the web UI's CSRF key secret are set in ${CONFIG_DIR}/environment${corevpn_also}"
        ;;
esac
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

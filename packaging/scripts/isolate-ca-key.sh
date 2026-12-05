#!/bin/sh
# Keep the CoreVPN CA private key where only the web UI's user (corevpn-web)
# can open it: /var/lib/corevpn-ca, a directory the VPN server (which never
# needs the key) cannot write. Run as root by the packages on install and
# upgrade (installed as /usr/lib/corevpn/isolate-ca-key).
#
# Unless the config already names a CA key (security.ca_key), a key in the
# config's data directory is moved there (renamed first, never following a
# link, then checked where the server can no longer change it) and the
# config is pointed at it. With no key yet, the config is pointed there so
# `corevpn-server setup` writes it there. Idempotent.
#
# Usage: isolate-ca-key [CONFIG]   (default /etc/corevpn/config.toml)

set -u

CONFIG="${1:-/etc/corevpn/config.toml}"
CA_DIR=/var/lib/corevpn-ca
NEW_KEY="${CA_DIR}/ca.key"
WEB_USER=corevpn-web
GROUP=corevpn

warn() {
    echo "corevpn: $*" >&2
}

install -d -m 0700 -o "${WEB_USER}" -g "${GROUP}" "${CA_DIR}" || exit 1
chown "${WEB_USER}:${GROUP}" "${CA_DIR}"
chmod 0700 "${CA_DIR}"

if [ ! -f "${CONFIG}" ]; then
    exit 0
fi

# The value of KEY in TOML table SECTION (a basic or literal string), or
# nothing. Tolerates spacing, comments and CRLF line ends.
toml_value() {
    awk -v sec="$1" -v key="$2" '
        { sub(/\r$/, "") }
        /^[[:space:]]*\[/ {
            h = $0
            sub(/#.*$/, "", h)
            gsub(/[[:space:]]/, "", h)
            in_sec = (h == "[" sec "]")
            next
        }
        in_sec && $0 ~ ("^[[:space:]]*" key "[[:space:]]*=") {
            v = $0
            sub(/^[^=]*=[[:space:]]*/, "", v)
            if (v ~ /^"/) { sub(/^"/, "", v); sub(/".*$/, "", v) }
            else if (v ~ /^\047/) { sub(/^\047/, "", v); sub(/\047.*$/, "", v) }
            else { sub(/[[:space:]]*(#.*)?$/, "", v) }
            print v
            exit
        }
    ' "${CONFIG}"
}

# Point security.ca_key at NEW_KEY: replace an existing (empty) ca_key in
# [security], else add it after the [security] header, else add the table.
set_ca_key() {
    tmp="${CONFIG}.corevpn-tmp"
    awk -v line="ca_key = \"${NEW_KEY}\"" '
        {
            raw[NR] = $0
            l = $0
            sub(/\r$/, "", l)
            if (l ~ /^[[:space:]]*\[/) {
                h = l
                sub(/#.*$/, "", h)
                gsub(/[[:space:]]/, "", h)
                in_sec = (h == "[security]")
                if (in_sec && !header) { header = NR }
            } else if (in_sec && !keyline && l ~ /^[[:space:]]*ca_key[[:space:]]*=/) {
                keyline = NR
            }
        }
        END {
            for (i = 1; i <= NR; i++) {
                if (i == keyline) { print line; continue }
                print raw[i]
                if (!keyline && i == header) { print line }
            }
            if (!keyline && !header) { print ""; print "[security]"; print line }
        }
    ' "${CONFIG}" > "${tmp}" || { rm -f "${tmp}"; return 1; }
    # Rewrite in place, keeping the config's owner and mode
    cat "${tmp}" > "${CONFIG}"
    rm -f "${tmp}"
}

if [ -n "$(toml_value security ca_key)" ]; then
    # Already named (by this script or the admin)
    exit 0
fi

DATA_DIR="$(toml_value server data_dir)"
OLD_KEY="${DATA_DIR:-/var/lib/corevpn}/ca.key"

if [ -e "${OLD_KEY}" ] || [ -L "${OLD_KEY}" ]; then
    if [ -e "${NEW_KEY}" ] || [ -L "${NEW_KEY}" ]; then
        warn "both ${OLD_KEY} and ${NEW_KEY} exist: keep the one matching" \
             "the CA certificate in ${NEW_KEY}, remove the other and run $0 again"
        exit 0
    fi
    mv -f "${OLD_KEY}" "${NEW_KEY}" || exit 1
    if [ -L "${NEW_KEY}" ] || [ ! -f "${NEW_KEY}" ] \
        || [ "$(stat -c %h "${NEW_KEY}")" != 1 ]; then
        mv -f "${NEW_KEY}" "${NEW_KEY}.rejected"
        warn "${OLD_KEY} was not a plain file; kept as ${NEW_KEY}.rejected" \
             "(the web UI cannot issue until a CA key is in place)"
        exit 0
    fi
    chown "${WEB_USER}:${GROUP}" "${NEW_KEY}"
    chmod 0600 "${NEW_KEY}"
fi

set_ca_key

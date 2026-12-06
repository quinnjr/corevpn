#!/bin/sh
# Keep the CoreVPN CA private key where only the web UI's user (corevpn-web)
# can open it: under /var/lib/corevpn-ca, a directory the VPN server (which
# never needs the key) cannot reach. Run as root by the packages on install
# and upgrade (installed as /usr/lib/corevpn/isolate-ca-key).
#
# For each config: unless it names a CA key elsewhere (security.ca_key), a
# key in its data directory is moved out (renamed first, never following a
# link, then checked where the server can no longer change it) and the
# config is pointed at it. With no key yet, the config is pointed there so
# `corevpn-server setup` writes it there. The data directory's ta.key is
# made readable by the corevpn group, for the web UI. Idempotent.
#
# Usage: isolate-ca-key                     /etc/corevpn/config.toml into
#                                           /var/lib/corevpn-ca, and each
#                                           /etc/corevpn/NAME/config.toml
#                                           (corevpn-server@NAME) into
#                                           /var/lib/corevpn-ca/NAME
#        isolate-ca-key CONFIG [CA_DIR [INHERITED_KEY]]
#                                           one config

set -u

CA_ROOT=/var/lib/corevpn-ca
REV_ROOT=/var/lib/corevpn-revocation
SERVER_USER=corevpn
WEB_USER=corevpn-web
GROUP=corevpn

warn() {
    echo "corevpn: $*" >&2
}

# The value of KEY in TOML table SECTION of file CONFIG (a basic or literal
# string), or nothing. Tolerates spacing, comments and CRLF line ends.
toml_value() {
    awk -v sec="$2" -v key="$3" '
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
    ' "$1"
}

# Set NAME in [security] of CONFIG to the path VALUE: replace an existing
# (empty) NAME there, else add it after the [security] header, else add the
# table.
set_security() {
    case "$3" in
        *\"* | *\\*)
            warn "not naming $3 in $1: a quote or backslash in the path"
            return 1
            ;;
    esac
    tmp="$1.corevpn-tmp"
    # (through the environment: awk -v would interpret backslashes)
    KEY_NAME="$2" KEY_LINE="$2 = \"$3\"" awk '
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
            } else if (in_sec && !keyline && l ~ ("^[[:space:]]*" ENVIRON["KEY_NAME"] "[[:space:]]*=")) {
                keyline = NR
            }
        }
        END {
            line = ENVIRON["KEY_LINE"]
            for (i = 1; i <= NR; i++) {
                if (i == keyline) { print line; continue }
                print raw[i]
                if (!keyline && i == header) { print line }
            }
            if (!keyline && !header) { print ""; print "[security]"; print line }
        }
    ' "$1" > "${tmp}" || { rm -f "${tmp}"; return 1; }
    # Rewrite in place, keeping the config's owner and mode (on failure,
    # the full new config stays in the temporary file)
    if ! cat "${tmp}" > "$1"; then
        warn "could not rewrite $1: the intended config is in ${tmp}"
        return 1
    fi
    rm -f "${tmp}"
}

# Move plain file FROM to TO (renamed, never following a link, then checked
# where the server can no longer change it) and give it to the web UI's
# user with MODE. Refuses (and keeps it as TO.rejected) anything else.
take_file() {
    # (checked before the move too: across filesystems mv copies, and the
    # copy would hide another link to the original)
    if [ ! -L "$1" ] && [ -f "$1" ] && [ "$(stat -c %h "$1")" != 1 ]; then
        warn "$1 has other hard links, which would stay in reach: not moved"
        return 1
    fi
    mv -f "$1" "$2" || return 1
    if [ -L "$2" ] || [ ! -f "$2" ] || [ "$(stat -c %h "$2")" != 1 ]; then
        mv -f "$2" "$2.rejected"
        warn "$1 was not a plain file; kept as $2.rejected"
        return 1
    fi
    chown "${WEB_USER}:${GROUP}" "$2"
    chmod "$3" "$2"
}

# isolate_revocations CONFIG DATA_DIR REV_DIR: unless CONFIG names its own
# revocation list, keep it in REV_DIR, which the web UI's user writes and
# the server (group corevpn) reads, instead of the server's data directory
# (which then need not be writable by the group)
isolate_revocations() {
    old_list="$2/revoked-clients.json"
    named="$(toml_value "$1" security revocation_list)"
    case "${named}" in
        "" | /*) ;;
        # relative to the data directory
        *) named="$2/${named}" ;;
    esac
    case "${named}" in
        "") ;;
        "$2"/*)
            # In the server's data directory, which the web UI cannot
            # write: moved like the default one
            old_list="${named}"
            ;;
        *)
            # The admin's own location
            return 0
            ;;
    esac
    new_list="$3/revoked-clients.json"
    case "${new_list}" in
        *\"* | *\\*)
            warn "skipping $1: a quote or backslash in ${new_list}"
            return 1
            ;;
    esac
    install -d -m 0750 -o "${WEB_USER}" -g "${GROUP}" "$3" || return 1
    chown "${WEB_USER}:${GROUP}" "$3"
    chmod 0750 "$3"
    if [ -e "${old_list}" ] || [ -L "${old_list}" ]; then
        if [ -e "${new_list}" ] || [ -L "${new_list}" ]; then
            warn "both ${old_list} and ${new_list} exist: merge them into" \
                 "${new_list}, remove the other and run $0 again"
            return 0
        fi
        take_file "${old_list}" "${new_list}" 0644 || return 0
    fi
    set_security "$1" revocation_list "${new_list}"
}

# isolate CONFIG CA_DIR REV_DIR [INHERITED_KEY [MAIN_CA_CERT]]: the CA key
# into CA_DIR and the revocation list into REV_DIR. INHERITED_KEY, the main
# config's key, named by an instance config (e.g. one copied from the
# example) is not that instance's own if its CA certificate differs from
# MAIN_CA_CERT (the main one's): then it has its own CA.
isolate() {
    config="$1"
    ca_dir="$2"
    rev_dir="$3"
    inherited="${4:-}"
    main_ca_cert="${5:-}"
    new_key="${ca_dir}/ca.key"

    if [ ! -f "${config}" ]; then
        return 0
    fi
    case "${new_key}" in
        *\"* | *\\*)
            warn "skipping ${config}: a quote or backslash in ${new_key}"
            return 1
            ;;
    esac

    data_dir="$(toml_value "${config}" server data_dir)"
    data_dir="${data_dir:-/var/lib/corevpn}"

    # The web UI reads ta.key through the group (only the corevpn group, as
    # the server does). chmod runs as the server's user, who owns the file:
    # a link planted in its directory can only lead to that user's own files.
    if [ -f "${data_dir}/ta.key" ] && [ ! -L "${data_dir}/ta.key" ] \
        && [ "$(stat -c %G "${data_dir}/ta.key")" = "${GROUP}" ]; then
        su -s /bin/sh -c 'chmod g+r "$0"' "${SERVER_USER}" "${data_dir}/ta.key" \
            || warn "could not make ${data_dir}/ta.key readable by the ${GROUP} group"
    fi

    isolate_revocations "${config}" "${data_dir}" "${rev_dir}" || status=1

    old_key="${data_dir}/ca.key"
    named="$(toml_value "${config}" security ca_key)"
    case "${named}" in
        "" | /*) ;;
        # relative to the data directory
        *) named="${data_dir}/${named}" ;;
    esac
    case "${named}" in
        "${data_dir}"/*)
            # In the server's reach: moved like the default one
            old_key="${named}"
            named=""
            ;;
    esac
    # (an instance sharing the main CA keeps it: only one with its own CA
    # certificate and key in its own data directory is given its own place)
    if [ -n "${inherited}" ] && [ "${named}" = "${inherited}" ] \
        && { [ -e "${old_key}" ] || [ -L "${old_key}" ]; } \
        && ! cmp -s "${data_dir}/ca.crt" "${main_ca_cert}"; then
        named=""
    fi
    if [ -n "${named}" ] && [ "${named}" != "${new_key}" ]; then
        # The admin's own location: theirs to manage
        if [ "${named}" != "${old_key}" ] && { [ -e "${old_key}" ] || [ -L "${old_key}" ]; }; then
            warn "${config} names ${named}, but ${old_key} also exists, where the VPN" \
                 "server can read it: remove it"
        fi
        return 0
    fi

    install -d -m 0700 -o "${WEB_USER}" -g "${GROUP}" "${ca_dir}" || return 1
    chown "${WEB_USER}:${GROUP}" "${ca_dir}"
    chmod 0700 "${ca_dir}"

    if [ -e "${old_key}" ] || [ -L "${old_key}" ]; then
        if [ -e "${new_key}" ] || [ -L "${new_key}" ]; then
            warn "both ${old_key} and ${new_key} exist: keep the one matching" \
                 "${data_dir}/ca.crt in ${new_key}, remove the other and run $0 again"
            return 0
        fi
        if ! take_file "${old_key}" "${new_key}" 0600; then
            warn "nothing can issue until a CA key is in place"
            return 0
        fi
    fi

    # (already named, e.g. by the shipped example config)
    if [ -z "${named}" ]; then
        set_security "${config}" ca_key "${new_key}"
    fi
}

if [ "$#" -gt 0 ]; then
    status=0
    isolate "$1" "${2:-${CA_ROOT}}" "${3:-${REV_ROOT}}" "${4:-}" "${5:-}" || status=1
    exit "${status}"
fi

install -d -m 0700 -o "${WEB_USER}" -g "${GROUP}" "${CA_ROOT}" || exit 1
chown "${WEB_USER}:${GROUP}" "${CA_ROOT}"
chmod 0700 "${CA_ROOT}"
install -d -m 0750 -o "${WEB_USER}" -g "${GROUP}" "${REV_ROOT}" || exit 1
chown "${WEB_USER}:${GROUP}" "${REV_ROOT}"
chmod 0750 "${REV_ROOT}"

status=0
isolate /etc/corevpn/config.toml "${CA_ROOT}" "${REV_ROOT}" || status=1
main_data_dir=/var/lib/corevpn
main_key="${CA_ROOT}/ca.key"
if [ -f /etc/corevpn/config.toml ]; then
    main_data_dir="$(toml_value /etc/corevpn/config.toml server data_dir)"
    main_data_dir="${main_data_dir:-/var/lib/corevpn}"
    # The main config's own key, which an instance config copied from it names
    main_key="$(toml_value /etc/corevpn/config.toml security ca_key)"
    case "${main_key}" in
        "") main_key="${CA_ROOT}/ca.key" ;;
        /*) ;;
        *) main_key="${main_data_dir}/${main_key}" ;;
    esac
fi
for config in /etc/corevpn/*/config.toml; do
    if [ -f "${config}" ]; then
        name="$(basename "$(dirname "${config}")")"
        data_dir="$(toml_value "${config}" server data_dir)"
        if [ "${data_dir:-/var/lib/corevpn}" = "${main_data_dir}" ]; then
            # The main data directory (handled above): nothing of its own
            continue
        fi
        isolate "${config}" "${CA_ROOT}/${name}" "${REV_ROOT}/${name}" "${main_key}" \
            "${main_data_dir}/ca.crt" || status=1
    fi
done
exit "${status}"

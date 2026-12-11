#!/bin/bash
# Uninstall CoreVPN
set -e

PREFIX="/usr/local"
PURGE=false

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --prefix)
            PREFIX="$2"
            shift 2
            ;;
        --purge)
            PURGE=true
            shift
            ;;
        --help)
            echo "Usage: $0 [options]"
            echo ""
            echo "Options:"
            echo "  --prefix DIR    Installation prefix (default: /usr/local)"
            echo "  --purge         Remove all data including certificates and logs"
            echo "  --help          Show this help"
            exit 0
            ;;
        *)
            echo "Unknown option: $1"
            exit 1
            ;;
    esac
done

echo "=== Uninstalling CoreVPN ==="
echo "Prefix: ${PREFIX}"
echo "Purge data: ${PURGE}"

# Check for root
if [[ $EUID -ne 0 ]]; then
    echo "This script must be run as root"
    exit 1
fi

# Stop services
echo "Stopping services..."
if command -v systemctl &> /dev/null; then
    # (the instances too, corevpn-server@NAME: running ones, and enabled
    # ones, as their links under /etc/systemd/system name them)
    instances="$( {
        systemctl list-units --all --plain --no-legend 'corevpn-server@*' 2>/dev/null \
            | awk '{ print $1 }'
        find /etc/systemd/system -name 'corevpn-server@?*.service' 2>/dev/null \
            | sed 's|.*/||'
    } | sort -u)"
    # shellcheck disable=SC2086 # (unit names, never blank)
    systemctl stop corevpn-web corevpn-server ${instances} 2>/dev/null || true
    # (one at a time: one unit with no file, e.g. removed earlier, would
    # fail a single call for all, leaving the others' links behind)
    for unit in corevpn-web corevpn-server ${instances}; do
        systemctl disable "${unit}" 2>/dev/null || true
    done
fi

# (the runlevels each OpenRC service is taken out of, told at the end, as a
# reinstall adds none back)
readd=()
if command -v rc-service &> /dev/null; then
    # (the copies too, corevpn-web.NAME and corevpn-server.NAME, links to
    # the scripts removed below: web UIs first, as they need their servers)
    for service in /etc/init.d/corevpn-web.* /etc/init.d/corevpn-web \
        /etc/init.d/corevpn-server.* /etc/init.d/corevpn-server; do
        if [[ -e "${service}" || -L "${service}" ]]; then
            rc-service "${service##*/}" stop 2>/dev/null || true
            for level in /etc/runlevels/*/; do
                if [[ -e "${level}${service##*/}" || -L "${level}${service##*/}" ]]; then
                    level="${level%/}"
                    # (a copy, which --purge removes, comes back only
                    # once made again: said so)
                    if [[ "${PURGE}" == "true" && "${service##*/}" == *.* ]]; then
                        readd+=("rc-update add ${service##*/} ${level##*/}  # once the copy is made again")
                    else
                        readd+=("rc-update add ${service##*/} ${level##*/}")
                    fi
                fi
            done
            # (from every runlevel, e.g. boot too, not only the current one)
            rc-update -a del "${service##*/}" 2>/dev/null || true
        fi
    done
fi

# Remove binaries
echo "Removing binaries..."
rm -f "${PREFIX}/bin/corevpn-server"
rm -f "${PREFIX}/bin/corevpn-cli"
# (the upgrade helper's marks in /run, a held server's runtime mask
# undone first: a reinstall before a reboot must never act on these)
if [[ -x "${PREFIX}/lib/corevpn/isolate-ca-key" ]]; then
    "${PREFIX}/lib/corevpn/isolate-ca-key" --unmask-held || true
fi
rm -f /run/corevpn-hold-servers /run/corevpn-hold-servers.tmp \
    /run/corevpn-hold-servers.masked /run/corevpn-env-refused /run/corevpn-web-paused \
    /run/corevpn-restart-mark /run/corevpn-stopped-for-upgrade /run/corevpn-old-*
rm -rf "${PREFIX}/lib/corevpn"

# Remove systemd units
echo "Removing systemd units..."
rm -f /lib/systemd/system/corevpn-server.service
rm -f /lib/systemd/system/corevpn-server@.service
rm -f /lib/systemd/system/corevpn-web.service
if command -v systemctl &> /dev/null; then
    systemctl daemon-reload
fi

# Remove OpenRC scripts
echo "Removing OpenRC scripts..."
rm -f /etc/init.d/corevpn-server
rm -f /etc/init.d/corevpn-web
# (the conf.d files are the admin's settings, e.g. the CA key's and
# revocation list's places the upgrade may have written there, which a
# reinstall keeps: removed only with --purge, as /etc/corevpn is; so are
# the copies' links, which work again once the scripts are reinstalled)
if [[ "${PURGE}" == "true" ]]; then
    rm -f /etc/conf.d/corevpn-server /etc/conf.d/corevpn-server.*
    rm -f /etc/conf.d/corevpn-web /etc/conf.d/corevpn-web.*
    rm -f /etc/init.d/corevpn-server.* /etc/init.d/corevpn-web.*
fi

# Purge data if requested
if [[ "${PURGE}" == "true" ]]; then
    echo "Purging data..."
    rm -rf /var/lib/corevpn /var/lib/corevpn-ca /var/lib/corevpn-revocation
    rm -rf /var/log/corevpn /var/log/corevpn-web /run/corevpn-web
    rm -rf /etc/corevpn

    # The users and group are kept: a CA key moved elsewhere (e.g. by
    # COREVPN_CA_KEY or security.ca_key) outlives the directories removed
    # above, and an id freed while it is theirs could go to another
    # package's user, which would then own it
    echo "All data in the default places purged."
    echo ""
    echo "The corevpn and corevpn-web users and the corevpn group are kept."
    echo "Remove anything else of theirs first (e.g. a CA key kept outside"
    echo "/var/lib/corevpn-ca), then:"
    echo "  userdel corevpn-web; userdel corevpn; groupdel corevpn"
else
    echo ""
    echo "Data directories preserved:"
    echo "  /var/lib/corevpn (certificates, state)"
    echo "  /var/lib/corevpn-ca (the CA private key)"
    echo "  /var/lib/corevpn-revocation (the revoked clients list)"
    echo "  /var/log/corevpn, /var/log/corevpn-web (logs)"
    echo "  /etc/corevpn (configuration)"
    echo "  /etc/conf.d/corevpn-* (OpenRC settings), where there"
    echo ""
    echo "To completely remove, run: $0 --purge"
fi
# (with --purge too: a reinstall otherwise starts nothing at boot)
if [[ ${#readd[@]} -gt 0 ]]; then
    echo ""
    echo "OpenRC services taken out of their runlevels; after reinstalling,"
    echo "add them back (servers first):"
    for ((i = ${#readd[@]} - 1; i >= 0; i--)); do
        echo "  ${readd[i]}"
    done
fi

echo ""
echo "=== Uninstall complete ==="

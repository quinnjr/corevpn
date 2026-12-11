%global _hardened_build 1

Name:           corevpn
Version:        0.1.0
Release:        1%{?dist}
Summary:        Secure OpenVPN-compatible VPN server with OAuth2 support

License:        MIT OR Apache-2.0
URL:            https://github.com/quinnjr/corevpn
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cargo >= 1.70
BuildRequires:  rust >= 1.70
BuildRequires:  openssl-devel
BuildRequires:  systemd-rpm-macros

Requires:       openssl
Requires(pre):  shadow-utils

%description
CoreVPN is a modern, secure VPN server that provides:
- Full OpenVPN protocol compatibility
- OAuth2/OIDC/SAML authentication support
- TLS 1.3 with modern cipher suites
- Flexible connection logging with ghost mode
- Web-based administration interface

%package server
Summary:        CoreVPN Server
Requires:       %{name}-common = %{version}-%{release}
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd

%description server
The CoreVPN server component providing VPN connectivity and
web-based administration.

%package cli
Summary:        CoreVPN Command-line Client
Requires:       %{name}-common = %{version}-%{release}

%description cli
Command-line client for connecting to CoreVPN and OpenVPN servers.

%package common
Summary:        Common files for CoreVPN

%description common
Common configuration and documentation files for CoreVPN.

%prep
%autosetup -n %{name}-%{version}

%build
cargo build --release --locked

%install
# Create directories
install -d %{buildroot}%{_bindir}
install -d %{buildroot}%{_unitdir}
install -d %{buildroot}%{_sysconfdir}/corevpn
install -d %{buildroot}%{_sharedstatedir}/corevpn
install -d %{buildroot}%{_localstatedir}/log/corevpn
install -d %{buildroot}%{_rundir}/corevpn
install -d %{buildroot}%{_docdir}/%{name}

# Install binaries
install -m 0755 target/release/corevpn-server %{buildroot}%{_bindir}/
install -m 0755 target/release/corevpn %{buildroot}%{_bindir}/corevpn-cli

# Install systemd units
install -m 0644 packaging/systemd/corevpn-server.service %{buildroot}%{_unitdir}/
install -m 0644 packaging/systemd/corevpn-server@.service %{buildroot}%{_unitdir}/
install -m 0644 packaging/systemd/corevpn-web.service %{buildroot}%{_unitdir}/

# Install the CA key isolation helper (run by %post)
install -D -m 0755 packaging/scripts/isolate-ca-key.sh %{buildroot}%{_prefix}/lib/corevpn/isolate-ca-key

# Install configuration
install -m 0644 packaging/config/config.toml.example %{buildroot}%{_sysconfdir}/corevpn/
install -m 0640 packaging/config/environment.example %{buildroot}%{_sysconfdir}/corevpn/

# Install documentation
install -m 0644 packaging/config/README.rpm %{buildroot}%{_docdir}/%{name}/

%pre server
# Create user and group
getent group corevpn >/dev/null || groupadd -r corevpn
getent passwd corevpn >/dev/null || \
    useradd -r -g corevpn -d %{_sharedstatedir}/corevpn -s /sbin/nologin \
    -c "CoreVPN Server" corevpn
# The web UI's own user: only it can read the CA private key
getent passwd corevpn-web >/dev/null || \
    useradd -r -g corevpn -d %{_sharedstatedir}/corevpn -s /sbin/nologin \
    -c "CoreVPN Web Admin" corevpn-web
exit 0

%post server
%systemd_post corevpn-server.service corevpn-web.service

# Set up directories
install -d -m 0750 -o corevpn -g corevpn %{_sharedstatedir}/corevpn
chmod 0750 %{_sharedstatedir}/corevpn
install -d -m 0750 -o corevpn -g corevpn %{_localstatedir}/log/corevpn
chown root:corevpn %{_sysconfdir}/corevpn
chmod 0750 %{_sysconfdir}/corevpn

# Create default config if missing
if [ ! -f %{_sysconfdir}/corevpn/config.toml ]; then
    cp %{_sysconfdir}/corevpn/config.toml.example %{_sysconfdir}/corevpn/config.toml
    chmod 0640 %{_sysconfdir}/corevpn/config.toml
    chown root:corevpn %{_sysconfdir}/corevpn/config.toml
fi

# (a held unit an earlier transaction masked, failing before its
# %posttrans unmasked it: unmasked now, before this one masks any)
if [ -d /run/systemd/system ]; then
    %{_prefix}/lib/corevpn/isolate-ca-key --unmask-held || true
fi

# Keep the CA private key where only the web UI's user can open it, out of
# the VPN server's reach, for the main config and each instance (moves a
# key from an older install; idempotent)
# (on an upgrade under systemd, which %posttrans finishes with a restart, a
# web UI it pauses is started there, once, after the servers)
if [ "$1" -ge 2 ] && [ -d /run/systemd/system ]; then
    COREVPN_WEB_RESTART_NEXT=1 %{_prefix}/lib/corevpn/isolate-ca-key || true
else
    %{_prefix}/lib/corevpn/isolate-ca-key || true
fi

# (without systemd, e.g. in a container, nothing here can restart them)
if [ "$1" -ge 2 ] && [ ! -d /run/systemd/system ]; then
    echo "If CoreVPN is running, restart its server(s) and web UI now: the CA key"
    echo "and revocation list may have moved, and a running server would keep"
    echo "watching the list's old place. The web UI must now run as corevpn-web"
    echo "(group corevpn): only that user can read the moved CA key and write"
    echo "the revocation list"
fi

# On upgrade, running services restart with the new units, once, in
# %posttrans: the web UI still runs as the old user, which can no longer
# read the moved CA key, and the servers still watch the revocation list's
# old place. An older package's %postun (which runs after this, instead of
# this one's) restarts the main server and web UI itself; %posttrans
# restarts only what it did not (e.g. the instances)
if [ "$1" -ge 2 ] && [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    %{_prefix}/lib/corevpn/isolate-ca-key --mark-restart || true
    # (no mark, e.g. /run full: %posttrans could not tell what the old
    # %postun restarted, so all running ones restart here, once more at
    # most, never left watching the list's old place)
    if [ ! -f /run/corevpn-restart-mark ]; then
        %{_prefix}/lib/corevpn/isolate-ca-key --restart-running || true
    fi
    # (a held server is masked until %posttrans, so that %postun cannot
    # restart it: it would not start again; isolate-ca-key said how to fix
    # it)
    %{_prefix}/lib/corevpn/isolate-ca-key --mask-held || true
fi

# Create environment file if missing
if [ ! -f %{_sysconfdir}/corevpn/environment ]; then
    cp %{_sysconfdir}/corevpn/environment.example %{_sysconfdir}/corevpn/environment
    chmod 0600 %{_sysconfdir}/corevpn/environment
fi

# Load TUN module
modprobe tun 2>/dev/null || :

echo ""
echo "CoreVPN Server installed successfully!"
echo ""
echo "Quick start:"
echo "  1. Edit %{_sysconfdir}/corevpn/config.toml"
echo "  2. Run: sudo corevpn-server setup --data-dir %{_sharedstatedir}/corevpn"
# (only what %{_sysconfdir}/corevpn/environment lacks, or holds but the web UI refuses: appending a
# second password, as on an upgrade, would replace the one in use. Each
# read as the services read it: its last line, e.g. `export NAME=value`,
# indented, or quoted, an empty value unset; a published password, as an
# old hint's literal text, or a CSRF key secret under 32 bytes, blank, the
# password, or of under 8 different characters, to be replaced)
corevpn_env_value() {
    sed -n -E "s/^[[:space:]]*(export[[:space:]]+)?$1=//p" %{_sysconfdir}/corevpn/environment 2>/dev/null | tail -n 1 \
        | sed -E "s/[[:blank:]]+\$//; s/^\"(.*)\"\$/\\1/; s/^'(.*)'\$/\\1/"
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
        echo "  3. Set the admin password and set the web UI's CSRF key secret in %{_sysconfdir}/corevpn/environment:"
        echo "     { echo \"COREVPN_ADMIN_PASSWORD=\$(openssl rand -base64 32)\"; echo \"COREVPN_WEB_CSRF_KEY=\$(openssl rand -base64 32)\"; } | sudo tee -a %{_sysconfdir}/corevpn/environment >/dev/null"
        ;;
    no-refused)
        echo "  3. Set the admin password and replace the web UI's CSRF key secret (one the web UI refuses: under 32 bytes, blank, the password, of under 8 different characters, or not UTF-8) in %{_sysconfdir}/corevpn/environment:"
        echo "     remove its COREVPN_WEB_CSRF_KEY lines, then:"
        echo "     { echo \"COREVPN_ADMIN_PASSWORD=\$(openssl rand -base64 32)\"; echo \"COREVPN_WEB_CSRF_KEY=\$(openssl rand -base64 32)\"; } | sudo tee -a %{_sysconfdir}/corevpn/environment >/dev/null"
        ;;
    no-yes)
        echo "  3. Set the admin password in %{_sysconfdir}/corevpn/environment:"
        echo "     echo \"COREVPN_ADMIN_PASSWORD=\$(openssl rand -base64 32)\" | sudo tee -a %{_sysconfdir}/corevpn/environment >/dev/null"
        ;;
    refused-no)
        echo "  3. Replace the admin password (one the web UI refuses: one this project published, holding a control character, or not UTF-8) and set the web UI's CSRF key secret in %{_sysconfdir}/corevpn/environment:"
        echo "     remove its COREVPN_ADMIN_PASSWORD lines, then:"
        echo "     { echo \"COREVPN_ADMIN_PASSWORD=\$(openssl rand -base64 32)\"; echo \"COREVPN_WEB_CSRF_KEY=\$(openssl rand -base64 32)\"; } | sudo tee -a %{_sysconfdir}/corevpn/environment >/dev/null"
        ;;
    refused-refused)
        echo "  3. Replace the admin password (one the web UI refuses: one this project published, holding a control character, or not UTF-8) and replace the web UI's CSRF key secret (one the web UI refuses: under 32 bytes, blank, the password, of under 8 different characters, or not UTF-8) in %{_sysconfdir}/corevpn/environment:"
        echo "     remove its COREVPN_ADMIN_PASSWORD and COREVPN_WEB_CSRF_KEY lines, then:"
        echo "     { echo \"COREVPN_ADMIN_PASSWORD=\$(openssl rand -base64 32)\"; echo \"COREVPN_WEB_CSRF_KEY=\$(openssl rand -base64 32)\"; } | sudo tee -a %{_sysconfdir}/corevpn/environment >/dev/null"
        ;;
    refused-yes)
        echo "  3. Replace the admin password (one the web UI refuses: one this project published, holding a control character, or not UTF-8) in %{_sysconfdir}/corevpn/environment:"
        echo "     remove its COREVPN_ADMIN_PASSWORD lines, then:"
        echo "     echo \"COREVPN_ADMIN_PASSWORD=\$(openssl rand -base64 32)\" | sudo tee -a %{_sysconfdir}/corevpn/environment >/dev/null"
        ;;
    yes-no)
        echo "  3. Set the web UI's CSRF key secret in %{_sysconfdir}/corevpn/environment (the admin password set there is kept):"
        echo "     echo \"COREVPN_WEB_CSRF_KEY=\$(openssl rand -base64 32)\" | sudo tee -a %{_sysconfdir}/corevpn/environment >/dev/null"
        ;;
    yes-refused)
        echo "  3. Replace the web UI's CSRF key secret (one the web UI refuses: under 32 bytes, blank, the password, of under 8 different characters, or not UTF-8) in %{_sysconfdir}/corevpn/environment (the admin password set there is kept):"
        echo "     remove its COREVPN_WEB_CSRF_KEY lines, then:"
        echo "     echo \"COREVPN_WEB_CSRF_KEY=\$(openssl rand -base64 32)\" | sudo tee -a %{_sysconfdir}/corevpn/environment >/dev/null"
        ;;
    yes-yes)
        echo "  3. The admin password and the web UI's CSRF key secret are set in %{_sysconfdir}/corevpn/environment"
        ;;
esac
echo "  4. Enable and start: sudo systemctl enable --now corevpn-server corevpn-web"
echo ""

%preun server
%systemd_preun corevpn-server.service corevpn-web.service
# (the instances too, corevpn-server@NAME, running or enabled, whose
# template goes with the package: on erase only)
if [ $1 -eq 0 ] && [ -d /run/systemd/system ]; then
    for unit in $( {
        systemctl list-units --all --plain --no-legend 'corevpn-server@*' 2>/dev/null \
            | awk '{ print $1 }'
        find /etc/systemd/system -name 'corevpn-server@?*.service' 2>/dev/null \
            | sed 's|.*/||'
    } | sort -u); do
        systemctl stop "${unit}" >/dev/null 2>&1 || :
        systemctl disable "${unit}" >/dev/null 2>&1 || :
    done
fi
if [ $1 -eq 0 ]; then
    # (the upgrade helper's marks in /run, a held server's runtime mask
    # undone first: a reinstall before a reboot must never act on these)
    %{_prefix}/lib/corevpn/isolate-ca-key --unmask-held || :
    rm -f /run/corevpn-hold-servers /run/corevpn-hold-servers.tmp \
        /run/corevpn-hold-servers.masked /run/corevpn-env-refused /run/corevpn-web-paused \
        /run/corevpn-restart-mark /run/corevpn-stopped-for-upgrade /run/corevpn-old-*
fi

%posttrans server
# (a held server unmasked, and its needs-restart mark from an older
# package's %postun cleared: newer macros restart marked units after the
# transaction, which would restart it into a failure; --restart-running
# below skips held servers itself)
%{_prefix}/lib/corevpn/isolate-ca-key --unmask-held || true
# (an upgrade's restart: see %post)
if [ -f /run/corevpn-restart-mark ]; then
    %{_prefix}/lib/corevpn/isolate-ca-key --restart-running --since-mark || true
fi
# (a web UI %post paused, also when the mark could not be written)
%{_prefix}/lib/corevpn/isolate-ca-key --start-paused-web || true

%postun server
# (no restart here: %posttrans restarts running services, except a server
# that would not start again)
%systemd_postun corevpn-server.service corevpn-web.service

%files server
%{_bindir}/corevpn-server
%{_unitdir}/corevpn-server.service
%{_unitdir}/corevpn-server@.service
%{_unitdir}/corevpn-web.service
%dir %{_prefix}/lib/corevpn
%dir %attr(0750,root,corevpn) %{_sysconfdir}/corevpn
%config(noreplace) %attr(0644,root,corevpn) %{_sysconfdir}/corevpn/config.toml.example
%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/corevpn/environment.example
%{_prefix}/lib/corevpn/isolate-ca-key
%dir %attr(0750,corevpn,corevpn) %{_sharedstatedir}/corevpn
%dir %attr(0750,corevpn,corevpn) %{_localstatedir}/log/corevpn

%files cli
%{_bindir}/corevpn-cli

%files common
%license LICENSE-MIT LICENSE-APACHE
%doc %{_docdir}/%{name}/

%changelog
* Fri Jan 02 2026 Joseph R. Quinn <quinn.josephr@protonmail.com> - 0.1.0-1
- Initial release
- OpenVPN-compatible protocol support
- OAuth2/OIDC/SAML authentication
- TLS 1.3 with modern cipher suites
- Ghost mode for zero-logging operation
- Web-based administration interface
- Systemd service integration

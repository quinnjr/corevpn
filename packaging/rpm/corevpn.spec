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
echo "  3. Set admin password: echo \"COREVPN_ADMIN_PASSWORD=\$(openssl rand -base64 32)\" | sudo tee -a %{_sysconfdir}/corevpn/environment >/dev/null"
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

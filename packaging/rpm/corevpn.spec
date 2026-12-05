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
install -m 0755 target/release/corevpn-cli %{buildroot}%{_bindir}/

# Install systemd units
install -m 0644 packaging/systemd/corevpn-server.service %{buildroot}%{_unitdir}/
install -m 0644 packaging/systemd/corevpn-server@.service %{buildroot}%{_unitdir}/
install -m 0644 packaging/systemd/corevpn-web.service %{buildroot}%{_unitdir}/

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
install -d -m 0770 -o corevpn -g corevpn %{_sharedstatedir}/corevpn
chmod 0770 %{_sharedstatedir}/corevpn
install -d -m 0750 -o corevpn -g corevpn %{_localstatedir}/log/corevpn
chown root:corevpn %{_sysconfdir}/corevpn
chmod 0750 %{_sysconfdir}/corevpn

# Create default config if missing
if [ ! -f %{_sysconfdir}/corevpn/config.toml ]; then
    cp %{_sysconfdir}/corevpn/config.toml.example %{_sysconfdir}/corevpn/config.toml
    chmod 0640 %{_sysconfdir}/corevpn/config.toml
    chown root:corevpn %{_sysconfdir}/corevpn/config.toml
fi

# The CA private key lives where only the web UI's user can open it, in a
# directory the VPN server (which never needs it) cannot write. A key from
# an older install is moved there: renamed first (never following a link),
# then checked where the server can no longer change it.
install -d -m 0700 -o corevpn-web -g corevpn /var/lib/corevpn-ca
chown corevpn-web:corevpn /var/lib/corevpn-ca
chmod 0700 /var/lib/corevpn-ca
if [ -e /var/lib/corevpn/ca.key ] || [ -L /var/lib/corevpn/ca.key ]; then
    if [ ! -e /var/lib/corevpn-ca/ca.key ]; then
        mv -f /var/lib/corevpn/ca.key /var/lib/corevpn-ca/ca.key
        if [ ! -L /var/lib/corevpn-ca/ca.key ] && [ -f /var/lib/corevpn-ca/ca.key ] \
            && [ "$(stat -c %h /var/lib/corevpn-ca/ca.key)" = 1 ]; then
            chown corevpn-web:corevpn /var/lib/corevpn-ca/ca.key
            chmod 0600 /var/lib/corevpn-ca/ca.key
        else
            mv -f /var/lib/corevpn-ca/ca.key /var/lib/corevpn-ca/ca.key.rejected
            echo "Warning: /var/lib/corevpn/ca.key was not a plain file; kept as" \
                 "/var/lib/corevpn-ca/ca.key.rejected" >&2
        fi
    else
        echo "Warning: both /var/lib/corevpn/ca.key and /var/lib/corevpn-ca/ca.key" \
             "exist; the VPN server can read the first: remove it" >&2
    fi
fi
# ...and the config names it (`setup` keeps this when it rewrites the config)
if [ -f /var/lib/corevpn-ca/ca.key ] && [ -f /etc/corevpn/config.toml ] \
    && ! grep -q '^[[:space:]]*ca_key[[:space:]]*=' /etc/corevpn/config.toml; then
    if grep -q '^\[security\][[:space:]]*$' /etc/corevpn/config.toml; then
        sed -i 's|^\[security\][[:space:]]*$|[security]\nca_key = "/var/lib/corevpn-ca/ca.key"|' \
            /etc/corevpn/config.toml
    else
        printf '\n[security]\nca_key = "/var/lib/corevpn-ca/ca.key"\n' >> /etc/corevpn/config.toml
    fi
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
echo "  3. Set admin password in %{_sysconfdir}/corevpn/environment"
echo "  4. Enable and start: sudo systemctl enable --now corevpn-server"
echo ""

%preun server
%systemd_preun corevpn-server.service corevpn-web.service

%postun server
%systemd_postun_with_restart corevpn-server.service corevpn-web.service

%files server
%{_bindir}/corevpn-server
%{_unitdir}/corevpn-server.service
%{_unitdir}/corevpn-server@.service
%{_unitdir}/corevpn-web.service
%dir %attr(0750,root,corevpn) %{_sysconfdir}/corevpn
%config(noreplace) %attr(0644,root,corevpn) %{_sysconfdir}/corevpn/config.toml.example
%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/corevpn/environment.example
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

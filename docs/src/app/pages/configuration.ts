import { Component, OnInit, inject } from '@angular/core';
import { RouterLink } from '@angular/router';
import { SidebarComponent, SidebarSection } from '../components/sidebar';
import { CodeBlockComponent } from '../components/code-block';
import { CalloutComponent } from '../components/callout';
import { SeoService } from '../services/seo.service';

@Component({
  selector: 'app-configuration',
  standalone: true,
  imports: [RouterLink, SidebarComponent, CodeBlockComponent, CalloutComponent],
  template: `
    <div class="min-h-screen pt-20">
      <div class="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-12">
        <div class="flex gap-12">
          <!-- Sidebar -->
          <app-sidebar [sections]="sidebarSections" />

          <!-- Content -->
          <main class="flex-1 min-w-0 prose-docs">
            <h1 class="text-4xl font-bold text-white mb-4">Configuration</h1>
            <p class="text-xl text-slate-400 mb-8">
              Complete reference for CoreVPN server configuration. All options can be set
              via config file, environment variables, or command-line flags.
            </p>

            <h2 id="config-file">Configuration File</h2>
            <p>
              The primary configuration file is <code>/etc/corevpn/config.toml</code>.
              Here's a complete example with all options:
            </p>

            <app-code-block
              language="toml"
              [code]="configToml" />

            <h2 id="environment-variables">Environment Variables</h2>
            <p>
              These environment variables are read; every other setting is in the
              configuration file:
            </p>

            <div class="card my-6 overflow-x-auto">
              <table>
                <thead>
                  <tr>
                    <th>Environment Variable</th>
                    <th>Config Key</th>
                    <th>Description</th>
                  </tr>
                </thead>
                <tbody>
                  @for (env of envVars; track env.name) {
                    <tr>
                      <td><code>{{ env.name }}</code></td>
                      <td><code>{{ env.config }}</code></td>
                      <td class="text-slate-400">{{ env.description }}</td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>

            <h2 id="server-settings">Server Settings</h2>

            <h3 id="network">Network Configuration</h3>
            <p>
              Configure the VPN network settings including the tunnel subnet and DNS servers.
            </p>

            <app-code-block
              language="toml"
              [code]="networkConfig" />

            <app-callout type="info" title="Subnet Selection">
              Choose a subnet that doesn't conflict with your existing network infrastructure.
              Common choices are 10.8.0.0/24, 172.16.0.0/24, or 192.168.100.0/24.
            </app-callout>

            <h3 id="security">Security Settings</h3>
            <p>
              CoreVPN uses modern TLS and encryption by default. Customize these settings
              for your security requirements:
            </p>

            <app-code-block
              language="toml"
              [code]="securityConfig" />

            <h2 id="authentication">Authentication</h2>
            <p>
              CoreVPN supports multiple authentication methods. You can combine certificate-based
              authentication with OAuth2 or SAML for enhanced security.
            </p>

            <h3 id="oauth2">OAuth2 / OIDC</h3>
            <app-code-block
              language="toml"
              [code]="oauth2Config" />

            <h3 id="saml">SAML</h3>
            <app-code-block
              language="toml"
              [code]="samlConfig" />

            <h2 id="logging">Logging Configuration</h2>
            <p>
              Control how connection events are logged. See the
              <a routerLink="/configuration/ghost-mode">Ghost Mode</a> documentation for
              privacy-focused configurations.
            </p>

            <app-code-block
              language="toml"
              [code]="loggingConfig" />

            <div class="grid sm:grid-cols-2 gap-4 mt-12">
              <a routerLink="/configuration/ghost-mode" class="card card-hover group">
                <h3 class="text-lg font-semibold text-white mb-2 group-hover:text-cyan-400 transition-colors">
                  👻 Ghost Mode
                </h3>
                <p class="text-sm text-slate-400">
                  Zero-logging configuration for maximum privacy.
                </p>
              </a>
              <a routerLink="/configuration/authentication" class="card card-hover group">
                <h3 class="text-lg font-semibold text-white mb-2 group-hover:text-cyan-400 transition-colors">
                  🔐 Authentication
                </h3>
                <p class="text-sm text-slate-400">
                  Detailed OAuth2/SAML integration guide.
                </p>
              </a>
            </div>
          </main>
        </div>
      </div>
    </div>
  `,
})
export class ConfigurationComponent implements OnInit {
  private readonly seo = inject(SeoService);

  ngOnInit(): void {
    this.seo.updateMeta({
      title: 'Configuration Reference',
      description:
        'Complete configuration reference for CoreVPN server. Learn about server settings, network configuration, security options, authentication (OAuth2/SAML), and logging.',
      keywords: [
        'CoreVPN configuration',
        'VPN config',
        'TOML config',
        'OAuth2 VPN',
        'SAML VPN',
        'server settings',
        'TLS configuration',
      ],
      canonicalUrl: 'https://quinnjr.github.io/corevpn/configuration',
      ogType: 'article',
      section: 'Configuration',
    });

    this.seo.addBreadcrumbSchema([
      { name: 'Home', url: '/' },
      { name: 'Configuration', url: '/configuration' },
    ]);
  }

  sidebarSections: SidebarSection[] = [
    {
      title: 'Configuration',
      items: [
        { label: 'Overview', path: '/configuration', icon: ['fas', 'cog'] },
        { label: 'Server Settings', path: '/configuration/server', icon: ['fas', 'server'] },
        { label: 'Network', path: '/configuration/network', icon: ['fas', 'globe'] },
        { label: 'Security', path: '/configuration/security', icon: ['fas', 'lock'] },
      ],
    },
    {
      title: 'Authentication',
      items: [
        { label: 'Overview', path: '/configuration/authentication', icon: ['fas', 'key'] },
        { label: 'OAuth2 / OIDC', path: '/configuration/oauth2', icon: ['fas', 'user-shield'] },
        { label: 'SAML', path: '/configuration/saml', icon: ['fas', 'file-lines'] },
        { label: 'Certificates', path: '/configuration/certificates', icon: ['fas', 'file'] },
      ],
    },
    {
      title: 'Privacy',
      items: [
        { label: 'Ghost Mode', path: '/configuration/ghost-mode', icon: ['fas', 'ghost'], badge: 'NEW' },
        { label: 'Logging', path: '/configuration/logging', icon: ['fas', 'file-lines'] },
        { label: 'Anonymization', path: '/configuration/anonymization', icon: ['fas', 'user-secret'] },
      ],
    },
  ];

  envVars = [
    { name: 'COREVPN_ADMIN_PASSWORD', config: '-', description: 'The web UI admin password (user admin): the web UI refuses to start without it' },
    { name: 'COREVPN_CA_KEY', config: 'security.ca_key', description: 'Path to the CA private key (overrides the config)' },
    { name: 'COREVPN_REVOCATION_LIST', config: 'security.revocation_list', description: 'Path to the revoked clients list (overrides the config)' },
    { name: 'COREVPN_USER, COREVPN_GROUP', config: '-', description: 'For corevpn-server started as root (e.g. in a container): the numeric uid and gid it drops privileges to (default: the data directory\'s owner, else nobody). Under OpenRC, COREVPN_USER in /etc/conf.d/corevpn-server is instead the user name the init script runs it as (group: corevpn)' },
    { name: 'COREVPN_WEB_CSRF_KEY', config: '-', description: 'Optional: a random secret of 32 bytes or more (e.g. from openssl rand -base64 32) the web UI makes its form (CSRF) key from; unset, the key comes from the admin password, and a captured page and its cookie can test guesses at that password. Give every web UI replica the same one (the Helm chart makes one)' },
    { name: 'COREVPN_WEB_TRUSTED_PROXIES', config: '-', description: 'Proxies (addresses or CIDRs, comma-separated) trusted to name a sign-in\'s client in X-Forwarded-For, so failed sign-ins slow only the client that made them; unset, each connection\'s own address. The proxy must add the client to X-Forwarded-For itself (nginx: proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for), never only pass on the client\'s own; a Forwarded header is not read. Same as web --trusted-proxy' },
    { name: 'COREVPN_WEB_SECURE_COOKIE', config: '-', description: 'When the web UI\'s session cookie is Secure: auto (default; when a TLS proxy in front says the request came over HTTPS), always, or never (e.g. behind a proxy that passes on a client\'s own X-Forwarded-Proto). auto reads the header\'s first value, the outermost proxy\'s: it must set it itself (nginx: proxy_set_header X-Forwarded-Proto $scheme), never append to one the client sent (Forwarded\'s proto is read only where no X-Forwarded-Proto is sent). Same as web --secure-cookie' },
    { name: 'COREVPN_GHOST_MODE', config: '-', description: 'OpenRC settings only: "yes" makes the init script start the server with --ghost' },
  ];

  configToml = `# CoreVPN Server Configuration

[server]
listen_address = "0.0.0.0"
listen_port = 1194
protocol = "udp"
log_level = "info"

[network]
subnet = "10.8.0.0/24"
dns_servers = ["1.1.1.1", "8.8.8.8"]
push_routes = ["0.0.0.0/0"]

[security]
tls_version = "1.3"
cipher = "AES-256-GCM"
auth = "SHA512"
tls_cert = "/etc/corevpn/server.crt"
tls_key = "/etc/corevpn/server.key"
ca_cert = "/etc/corevpn/ca.crt"
dh_params = "/etc/corevpn/dh.pem"

# (the web UI has no section here: it signs in user admin with the
# COREVPN_ADMIN_PASSWORD environment variable, and listens on
# 127.0.0.1:8080 unless \`corevpn-server web --listen\` says otherwise)

[logging]
connection_mode = "none"  # none, memory, file, database, both`;

  networkConfig = `[network]
# VPN tunnel subnet
subnet = "10.8.0.0/24"

# DNS servers pushed to clients
dns_servers = ["1.1.1.1", "1.0.0.1"]

# Routes to push to clients
# Use ["0.0.0.0/0"] for full tunnel
push_routes = [
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16"
]

# Enable IPv6
ipv6_enabled = false
ipv6_subnet = "fd00::/64"`;

  securityConfig = `[security]
# TLS is always 1.3 with post-quantum (ML-KEM) key exchange only.
# Clients need OpenSSL 3.5+ and a client certificate from this CA.

# Data channel cipher: chacha20-poly1305 or aes-256-gcm (256-bit only)
cipher = "chacha20-poly1305"

# HMAC authentication of control packets
tls_auth = true

# Certificate lifetimes (new certificates use ML-DSA-65)
cert_lifetime_days = 3650
client_cert_lifetime_days = 90

# Key renegotiation interval in seconds
reneg_sec = 3600

# Revoked-clients list (default: revoked-clients.json in the data directory).
# Revoke with: corevpn-server revoke --user <name>
# revocation_list = "/var/lib/corevpn-revocation/revoked-clients.json"

# CA private key (default: ca.key in the data directory). Only issuing needs it;
# keep it where the VPN server cannot read it (also COREVPN_CA_KEY).
# ca_key = "/var/lib/corevpn-ca/ca.key"`;

  oauth2Config = `[auth.oauth2]
enabled = true
provider = "oidc"

# OIDC Configuration
issuer_url = "https://auth.example.com"
client_id = "corevpn"
client_secret = "your-client-secret"

# Scopes to request
scopes = ["openid", "profile", "email"]

# Redirect URI for callback
redirect_uri = "https://vpn.example.com/auth/callback"

# Username claim from token
username_claim = "preferred_username"

# Group claim for authorization
groups_claim = "groups"
allowed_groups = ["vpn-users"]`;

  samlConfig = `[auth.saml]
enabled = true

# Identity Provider metadata URL
idp_metadata_url = "https://idp.example.com/metadata"

# Or provide metadata directly
# idp_metadata_file = "/etc/corevpn/idp-metadata.xml"

# Service Provider settings
sp_entity_id = "https://vpn.example.com/saml"
sp_acs_url = "https://vpn.example.com/saml/acs"

# Certificate for signing requests
sp_cert = "/etc/corevpn/saml.crt"
sp_key = "/etc/corevpn/saml.key"

# Attribute mapping
username_attribute = "uid"
groups_attribute = "memberOf"`;

  loggingConfig = `[logging]
# Connection logging mode: none, memory, file, database, both
connection_mode = "file"
connection_log_file = "/var/log/corevpn/connections.log"
# (for database or both)
# connection_log_db = "/var/lib/corevpn/connections.db"

# Retention settings
[logging.retention]
days = 90
max_file_size_mb = 100
max_files = 10

# Anonymization settings
[logging.anonymization]
hash_client_ips = true
hash_usernames = false
round_timestamps = true

# Events to log
[logging.connection_events]
connects = true
disconnects = true
auth_events = true
transfer_stats = false`;
}

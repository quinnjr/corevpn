import { Component, OnInit, inject } from '@angular/core';
import { RouterLink } from '@angular/router';
import { SidebarComponent, SidebarSection } from '../components/sidebar';
import { CodeBlockComponent } from '../components/code-block';
import { CalloutComponent } from '../components/callout';
import { SeoService } from '../services/seo.service';

@Component({
  selector: 'app-ghost-mode',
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
            <nav aria-label="Breadcrumb" class="mb-6">
              <ol class="flex items-center gap-2 text-sm text-slate-400" itemscope itemtype="https://schema.org/BreadcrumbList">
                <li itemprop="itemListElement" itemscope itemtype="https://schema.org/ListItem">
                  <a routerLink="/" itemprop="item" class="hover:text-white">
                    <span itemprop="name">Home</span>
                  </a>
                  <meta itemprop="position" content="1" />
                </li>
                <li aria-hidden="true">/</li>
                <li itemprop="itemListElement" itemscope itemtype="https://schema.org/ListItem">
                  <a routerLink="/configuration" itemprop="item" class="hover:text-white">
                    <span itemprop="name">Configuration</span>
                  </a>
                  <meta itemprop="position" content="2" />
                </li>
                <li aria-hidden="true">/</li>
                <li itemprop="itemListElement" itemscope itemtype="https://schema.org/ListItem">
                  <span itemprop="name" class="text-white">Ghost Mode</span>
                  <meta itemprop="position" content="3" />
                </li>
              </ol>
            </nav>

            <article itemscope itemtype="https://schema.org/TechArticle">
              <header>
                <div class="flex items-center gap-4 mb-4">
                  <h1 class="text-4xl font-bold text-white" itemprop="headline">Ghost Mode</h1>
                  <span class="badge badge-purple">Privacy</span>
                </div>
                <p class="text-xl text-slate-400 mb-8" itemprop="description">
                  When privacy is paramount, Ghost Mode ensures absolutely zero connection logging.
                  No files, no database, no memory traces.
                </p>
                <meta itemprop="datePublished" content="2026-01-02" />
                <meta itemprop="dateModified" content="2026-01-02" />
              </header>

              <app-callout type="ghost" title="Maximum Privacy">
                Ghost Mode implements the NullConnectionLogger, which discards all connection
                events immediately. There is no way to recover connection history when this
                mode is active.
              </app-callout>

              <section id="overview" aria-labelledby="overview-heading">
                <h2 id="overview-heading">What is Ghost Mode?</h2>
                <p>
                  Ghost Mode is CoreVPN's zero-logging feature. When enabled, the server uses
                  a <code>NullConnectionLogger</code> that:
                </p>
                <ul>
                  <li>Discards all connection events immediately</li>
                  <li>Maintains no in-memory connection history</li>
                  <li>Writes nothing to disk or database</li>
                  <li>Provides no audit trail whatsoever</li>
                </ul>

                <p>
                  This is ideal for privacy-conscious deployments, whistleblower protection,
                  and scenarios where connection metadata could be legally compelled.
                </p>
              </section>

              <section id="enable" aria-labelledby="enable-heading">
                <h2 id="enable-heading">Enabling Ghost Mode</h2>

                <h3>Method 1: CLI Flag</h3>
                <p>The simplest way to enable Ghost Mode is with the <code>--ghost</code> flag:</p>
                <app-code-block
                  language="bash"
                  [code]="'corevpn-server run --ghost'" />

                <h3>Method 2: OpenRC Setting</h3>
                <p>
                  Under OpenRC, the init script adds <code>--ghost</code> when its settings say so
                  (only the init script reads this, not <code>corevpn-server</code> itself):
                </p>
                <app-code-block
                  language="bash"
                  [code]="ghostOpenrc" />

                <h3>Method 3: Configuration File</h3>
                <app-code-block
                  language="toml"
                  [code]="ghostConfig" />

                <h3>Method 4: Docker</h3>
                <app-code-block
                  language="bash"
                  [code]="dockerGhost" />

                <h3>Method 5: Kubernetes/Helm</h3>
                <app-code-block
                  language="bash"
                  [code]="k8sGhost" />
              </section>

              <section id="logging-modes" aria-labelledby="logging-modes-heading">
                <h2 id="logging-modes-heading">Logging Modes Comparison</h2>
                <p>
                  CoreVPN supports four logging modes. Choose based on your privacy and
                  compliance requirements:
                </p>

                <div class="card my-6 overflow-x-auto">
                  <table>
                    <thead>
                      <tr>
                        <th scope="col">Mode</th>
                        <th scope="col">Storage</th>
                        <th scope="col">Persistence</th>
                        <th scope="col">Use Case</th>
                      </tr>
                    </thead>
                    <tbody>
                      @for (mode of loggingModes; track mode.name) {
                        <tr>
                          <td>
                            <code>{{ mode.name }}</code>
                            @if (mode.ghost) {
                              <span class="ml-2 text-purple-400">👻</span>
                            }
                          </td>
                          <td class="text-slate-400">{{ mode.storage }}</td>
                          <td>
                            <span [class]="mode.persistent ? 'text-amber-400' : 'text-emerald-400'">
                              {{ mode.persistence }}
                            </span>
                          </td>
                          <td class="text-slate-400">{{ mode.useCase }}</td>
                        </tr>
                      }
                    </tbody>
                  </table>
                </div>
              </section>

              <section id="anonymization" aria-labelledby="anonymization-heading">
                <h2 id="anonymization-heading">Alternative: Anonymized Logging</h2>
                <p>
                  If you need some logging for operational purposes but want to protect
                  user privacy, consider using anonymized logging instead of full Ghost Mode:
                </p>

                <app-code-block
                  language="toml"
                  [code]="anonymizedConfig" />

                <h3>Anonymization Features</h3>
                <ul>
                  <li><strong>IP Hashing:</strong> Client IPs are hashed with a daily-rotating salt</li>
                  <li><strong>Username Hashing:</strong> Usernames become irreversible hashes</li>
                  <li><strong>Timestamp Rounding:</strong> Connection times rounded to reduce precision</li>
                </ul>

                <app-callout type="info" title="Legal Considerations">
                  Ghost Mode may not be appropriate for all deployments. Some jurisdictions
                  require VPN operators to maintain connection logs. Consult with legal
                  counsel regarding your logging obligations.
                </app-callout>
              </section>

              <section id="verification" aria-labelledby="verification-heading">
                <h2 id="verification-heading">Verifying Ghost Mode</h2>
                <p>
                  To verify Ghost Mode is active, check the server logs at startup:
                </p>

                <app-code-block
                  language="text"
                  [code]="verifyOutput" />

                <p>
                  With the ghost Compose file, which starts the server with <code>--ghost</code>
                  (overriding the config), check its log in <code>deploy/</code>:
                </p>

                <app-code-block
                  language="bash"
                  [code]="apiCheck" />
              </section>

              <section id="security" aria-labelledby="security-heading">
                <h2 id="security-heading">Security Considerations</h2>

                <app-callout type="warning" title="Memory Forensics">
                  While Ghost Mode prevents persistent logging, active connections still
                  exist in memory. On server shutdown, memory is securely wiped, but be
                  aware that memory forensics during operation could reveal active sessions.
                </app-callout>

                <p>For maximum security in addition to Ghost Mode:</p>
                <ul>
                  <li>Use encrypted memory (TRESOR, encrypted swap)</li>
                  <li>Deploy on trusted hardware with TPM</li>
                  <li>Disable core dumps: <code>ulimit -c 0</code></li>
                  <li>Use secure deletion tools on any temporary files</li>
                  <li>Consider running in a TEE (Trusted Execution Environment)</li>
                </ul>
              </section>

              <!-- FAQ Section for AEO -->
              <section id="faq" aria-labelledby="faq-heading" class="mt-12">
                <h2 id="faq-heading">Frequently Asked Questions</h2>
                <div class="space-y-4 mt-6">
                  @for (faq of faqs; track faq.question) {
                    <details class="group card" itemscope itemprop="mainEntity" itemtype="https://schema.org/Question">
                      <summary class="flex items-center justify-between cursor-pointer list-none">
                        <h3 class="text-base font-medium text-white pr-4" itemprop="name">{{ faq.question }}</h3>
                        <svg class="w-5 h-5 text-slate-400 group-open:rotate-180 transition-transform" fill="none" stroke="currentColor" viewBox="0 0 24 24" aria-hidden="true">
                          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7" />
                        </svg>
                      </summary>
                      <div class="mt-4 text-slate-400 text-sm" itemscope itemprop="acceptedAnswer" itemtype="https://schema.org/Answer">
                        <p itemprop="text">{{ faq.answer }}</p>
                      </div>
                    </details>
                  }
                </div>
              </section>

              <div class="grid sm:grid-cols-2 gap-4 mt-12">
                <a routerLink="/configuration/logging" class="card card-hover group">
                  <h3 class="text-lg font-semibold text-white mb-2 group-hover:text-cyan-400 transition-colors">
                    📝 Logging Options
                  </h3>
                  <p class="text-sm text-slate-400">
                    Full documentation on all logging backends.
                  </p>
                </a>
                <a routerLink="/configuration/anonymization" class="card card-hover group">
                  <h3 class="text-lg font-semibold text-white mb-2 group-hover:text-cyan-400 transition-colors">
                    🎭 Anonymization
                  </h3>
                  <p class="text-sm text-slate-400">
                    Privacy-preserving logging techniques.
                  </p>
                </a>
              </div>
            </article>
          </main>
        </div>
      </div>
    </div>
  `,
})
export class GhostModeComponent implements OnInit {
  private readonly seo = inject(SeoService);

  sidebarSections: SidebarSection[] = [
    {
      title: 'Privacy',
      items: [
        { label: 'Ghost Mode', path: '/configuration/ghost-mode', icon: ['fas', 'ghost'], badge: 'NEW' },
        { label: 'Logging', path: '/configuration/logging', icon: ['fas', 'file-lines'] },
        { label: 'Anonymization', path: '/configuration/anonymization', icon: ['fas', 'user-secret'] },
      ],
    },
    {
      title: 'Related',
      items: [
        { label: 'Configuration', path: '/configuration', icon: ['fas', 'cog'] },
        { label: 'Security', path: '/configuration/security', icon: ['fas', 'lock'] },
      ],
    },
  ];

  loggingModes = [
    {
      name: 'none',
      storage: 'None',
      persistence: 'Nothing stored',
      persistent: false,
      useCase: 'Maximum privacy, no audit trail',
      ghost: true,
    },
    {
      name: 'memory',
      storage: 'RAM only',
      persistence: 'Lost on restart',
      persistent: false,
      useCase: 'Volatile debugging, no disk writes',
      ghost: false,
    },
    {
      name: 'file',
      storage: 'Log files',
      persistence: 'Persistent',
      persistent: true,
      useCase: 'Standard deployments, log rotation',
      ghost: false,
    },
    {
      name: 'database',
      storage: 'SQLite/PostgreSQL',
      persistence: 'Persistent',
      persistent: true,
      useCase: 'Queryable audit logs, compliance',
      ghost: false,
    },
  ];

  faqs = [
    {
      question: 'Does Ghost Mode affect VPN performance?',
      answer: 'No, Ghost Mode actually slightly improves performance since no logging operations are performed. The NullConnectionLogger is a no-op that immediately discards all events.',
    },
    {
      question: 'Can I enable Ghost Mode temporarily?',
      answer: 'Yes, you can enable Ghost Mode using the --ghost CLI flag for a single session, or toggle it via environment variables. Configuration file changes require a server restart.',
    },
    {
      question: 'Is Ghost Mode compliant with GDPR?',
      answer: 'Ghost Mode supports GDPR compliance by ensuring no personal data is collected or stored. However, you should consult legal counsel as requirements vary by jurisdiction and use case.',
    },
    {
      question: 'Can I recover logs after enabling Ghost Mode?',
      answer: 'No, Ghost Mode permanently discards all connection events. There is no way to recover data that was never stored. If you need logging for a specific period, disable Ghost Mode first.',
    },
    {
      question: 'Does Ghost Mode affect the admin dashboard?',
      answer: 'The admin dashboard does not yet show connections in any mode: the web UI runs apart from the VPN server and cannot see its sessions. Ghost Mode changes what the server logs, not what the web UI shows.',
    },
  ];

  ghostOpenrc = `# /etc/conf.d/corevpn-server
COREVPN_GHOST_MODE="yes"`;

  ghostConfig = `[logging]
# Ghost Mode - no connection logging whatsoever
connection_mode = "none"`;

  dockerGhost = `cd corevpn/deploy

# Once: create the config and PKI (the CA key only in corevpn-admin's volume)
docker compose -f docker-compose.ghost.yaml run --rm corevpn-admin

# The VPN server, with no logging
docker compose -f docker-compose.ghost.yaml up -d`;

  k8sGhost = `# Using the ghost mode values file
helm install corevpn ./deploy/helm/corevpn \\
  -f ./deploy/helm/corevpn/values-ghost.yaml

# Or set explicitly
helm install corevpn ./deploy/helm/corevpn \\
  --set logging.connectionMode=none \\
  --set server.ghostMode=true`;

  anonymizedConfig = `[logging]
connection_mode = "file"
connection_log_file = "/var/log/corevpn/connections.log"

[logging.retention]
days = 7

[logging.anonymization]
# Hash client IPs
hash_client_ips = true

# Hash usernames (irreversible)
hash_usernames = true

# Round timestamps to reduce precision
round_timestamps = true

[logging.connection_events]
# Only log what you need
connects = true
disconnects = true
auth_events = true
transfer_stats = false  # Don't log bandwidth`;

  verifyOutput = `[2026-01-02T10:00:00Z INFO  corevpn_server] Starting CoreVPN Server v0.1.0
[2026-01-02T10:00:00Z WARN  corevpn_server] 🔒 Ghost mode enabled - NO connection logging
[2026-01-02T10:00:00Z INFO  corevpn_server] Logger: NullConnectionLogger
[2026-01-02T10:00:00Z INFO  corevpn_server] Listening on 0.0.0.0:1194 (UDP)`;

  apiCheck = `docker compose -f docker-compose.ghost.yaml logs corevpn-server | grep 'Ghost mode enabled'`;

  ngOnInit(): void {
    this.seo.updateMeta({
      title: 'Ghost Mode - Zero Logging VPN',
      description:
        "Ghost Mode is CoreVPN's zero-logging feature. When enabled, the server discards all connection events, maintains no history, and writes nothing to disk for maximum privacy.",
      keywords: [
        'Ghost Mode',
        'zero logging',
        'no logs VPN',
        'privacy VPN',
        'CoreVPN',
        'NullConnectionLogger',
        'anonymous VPN',
        'GDPR VPN',
      ],
      canonicalUrl: 'https://quinnjr.github.io/corevpn/configuration/ghost-mode',
      ogType: 'article',
      section: 'Privacy',
    });

    this.seo.addBreadcrumbSchema([
      { name: 'Home', url: '/' },
      { name: 'Configuration', url: '/configuration' },
      { name: 'Ghost Mode', url: '/configuration/ghost-mode' },
    ]);

    this.seo.addFAQSchema(this.faqs);

    this.seo.addTechArticleSchema(
      'Ghost Mode - Zero Logging VPN Configuration',
      'Complete guide to enabling and using Ghost Mode in CoreVPN for maximum privacy with zero connection logging.',
      '2026-01-02'
    );
  }
}

import { Component, OnInit, inject } from '@angular/core';
import { RouterLink } from '@angular/router';
import { SidebarComponent, SidebarSection } from '../components/sidebar';
import { CodeBlockComponent } from '../components/code-block';
import { CalloutComponent } from '../components/callout';
import { SeoService } from '../services/seo.service';

@Component({
  selector: 'app-getting-started',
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
                  <span itemprop="name" class="text-white">Getting Started</span>
                  <meta itemprop="position" content="2" />
                </li>
              </ol>
            </nav>

            <article itemscope itemtype="https://schema.org/TechArticle">
              <header>
                <h1 class="text-4xl font-bold text-white mb-4" itemprop="headline">Getting Started</h1>
                <p class="text-xl text-slate-400 mb-8" itemprop="description">
                  Get CoreVPN up and running in minutes. Choose your deployment method and follow the guide.
                </p>
                <meta itemprop="datePublished" content="2026-01-02" />
                <meta itemprop="dateModified" content="2026-01-02" />
              </header>

              <app-callout type="info" title="Prerequisites">
                Before you begin, ensure you have Docker installed and running.
                For Kubernetes deployments, you'll need kubectl and Helm configured.
              </app-callout>

              <section id="quick-start" aria-labelledby="quick-start-heading">
                <h2 id="quick-start-heading">Quick Start with Docker Compose</h2>
                <p>
                  The repository's Compose file runs the VPN server and the web UI in separate
                  containers, so the server never holds the CA key or the admin password. It
                  builds the image from the checkout (a Rust release build: the first run takes
                  a while):
                </p>

                <app-code-block
                  language="bash"
                  [code]="dockerQuickStart" />

                <p>
                  This starts the VPN server on port 1194 (UDP) and the web UI on
                  <code>http://localhost:8080</code>. A bare <code>docker run</code> of the image
                  has no config or PKI to start from.
                </p>
              </section>

              <section id="docker-compose" aria-labelledby="docker-compose-heading">
                <h2 id="docker-compose-heading">Ghost Mode with Docker Compose</h2>
                <p>
                  For zero logging, use <code>deploy/docker-compose.ghost.yaml</code>, where only
                  the one-shot <code>corevpn-admin</code> container holds the CA key:
                </p>

                <app-code-block
                  language="bash"
                  [code]="dockerCompose" />
              </section>

              <section id="access-admin" aria-labelledby="access-admin-heading">
                <h2 id="access-admin-heading">Access the Admin Interface</h2>
                <p>
                  Once running, access the web UI at
                  <code>http://localhost:8080</code> with:
                </p>

                <div class="card my-6">
                  <table class="w-full">
                    <tbody>
                      <tr>
                        <td class="font-medium text-slate-300">Username</td>
                        <td><code>admin</code></td>
                      </tr>
                      <tr>
                        <td class="font-medium text-slate-300">Password</td>
                        <td>the one in <code>deploy/.env</code> (<code>COREVPN_ADMIN_PASSWORD</code>)</td>
                      </tr>
                    </tbody>
                  </table>
                </div>

                <app-callout type="warning" title="Security Notice">
                  There is no default password: without one, or with one this project ever
                  published as an example, the web UI refuses to start. Use a random one, e.g.
                  from <code>openssl rand -base64 32</code>.
                </app-callout>
              </section>

              <section id="generate-client" aria-labelledby="generate-client-heading">
                <h2 id="generate-client-heading">Generate Client Configuration</h2>
                <p>
                  From the admin interface, navigate to <strong>Clients</strong> and click
                  <strong>Quick Generate</strong>. This will create a new client and provide
                  the <code>.ovpn</code> configuration file for download.
                </p>

                <p>
                  Alternatively, use the CLI:
                </p>

                <app-code-block
                  language="bash"
                  [code]="cliGenerate" />
              </section>

              <section id="connect" aria-labelledby="connect-heading">
                <h2 id="connect-heading">Connect with OpenVPN</h2>
                <p>
                  Use any OpenVPN-compatible client to connect. Popular options include:
                </p>

                <ul>
                  <li><strong>Windows/macOS/Linux:</strong> OpenVPN Connect or official OpenVPN client</li>
                  <li><strong>iOS:</strong> OpenVPN Connect from App Store</li>
                  <li><strong>Android:</strong> OpenVPN for Android from Play Store</li>
                </ul>

                <app-code-block
                  language="bash"
                  [code]="openvpnConnect" />
              </section>

              <section id="next-steps" aria-labelledby="next-steps-heading">
                <h2 id="next-steps-heading">Next Steps</h2>
                <div class="grid sm:grid-cols-2 gap-4 mt-6">
                  <a routerLink="/configuration" class="card card-hover group">
                    <h3 class="text-lg font-semibold text-white mb-2 group-hover:text-cyan-400 transition-colors">
                      Configuration
                    </h3>
                    <p class="text-sm text-slate-400">
                      Deep dive into server configuration options and authentication.
                    </p>
                  </a>
                  <a routerLink="/configuration/ghost-mode" class="card card-hover group">
                    <h3 class="text-lg font-semibold text-white mb-2 group-hover:text-cyan-400 transition-colors">
                      Ghost Mode
                    </h3>
                    <p class="text-sm text-slate-400">
                      Learn about zero-logging and privacy features.
                    </p>
                  </a>
                  <a routerLink="/deployment/kubernetes" class="card card-hover group">
                    <h3 class="text-lg font-semibold text-white mb-2 group-hover:text-cyan-400 transition-colors">
                      Kubernetes Deployment
                    </h3>
                    <p class="text-sm text-slate-400">
                      Deploy CoreVPN on Kubernetes with Helm.
                    </p>
                  </a>
                  <a routerLink="/api" class="card card-hover group">
                    <h3 class="text-lg font-semibold text-white mb-2 group-hover:text-cyan-400 transition-colors">
                      API Reference
                    </h3>
                    <p class="text-sm text-slate-400">
                      Explore the REST and management APIs.
                    </p>
                  </a>
                </div>
              </section>
            </article>
          </main>
        </div>
      </div>
    </div>
  `,
})
export class GettingStartedComponent implements OnInit {
  private readonly seo = inject(SeoService);

  sidebarSections: SidebarSection[] = [
    {
      title: 'Getting Started',
      items: [
        { label: 'Quick Start', path: '/getting-started', icon: ['fas', 'rocket'] },
        { label: 'Installation', path: '/getting-started/installation', icon: ['fas', 'cube'] },
        { label: 'First Connection', path: '/getting-started/first-connection', icon: ['fas', 'plug'] },
      ],
    },
    {
      title: 'Basics',
      items: [
        { label: 'Architecture', path: '/getting-started/architecture', icon: ['fas', 'server'] },
        { label: 'Client Setup', path: '/getting-started/client-setup', icon: ['fas', 'laptop'] },
        { label: 'Troubleshooting', path: '/getting-started/troubleshooting', icon: ['fas', 'wrench'] },
      ],
    },
  ];

  dockerQuickStart = `git clone https://github.com/quinnjr/corevpn.git && cd corevpn/deploy

# The web UI's admin password, kept in deploy/.env (mode 0600), which
# Compose reads: read it there when you sign in, never printed here
(umask 077; printf 'COREVPN_ADMIN_PASSWORD=%s\\n' "$(openssl rand -base64 32)" > .env)

# Once: create the config and PKI, with the CA key in a volume only the
# web UI mounts
docker compose run --rm corevpn-setup

# The VPN server, and the web UI that issues client configs
docker compose up -d`;

  dockerCompose = `cd corevpn/deploy

# Once: create the config and PKI (the CA key only in corevpn-admin's volume)
docker compose -f docker-compose.ghost.yaml run --rm corevpn-admin

# The VPN server, with no logging
docker compose -f docker-compose.ghost.yaml up -d`;

  cliGenerate = `# In deploy/: issued by the web UI's container, the only one with the CA
# key, and saved private (it holds the client's private key), never over a
# file that is there
(umask 077; set -C; { [ ! -e my-laptop.ovpn ] \\
    || { echo 'my-laptop.ovpn exists: choose another name' >&2; false; }; } \\
  && cfg="$(docker compose exec -T corevpn-web \\
  corevpn-server client --user my-laptop --output /dev/stdout)" \\
  && printf '%s\\n' "$cfg" > my-laptop.ovpn)`;

  openvpnConnect = `# Linux
sudo openvpn --config my-laptop.ovpn

# macOS (with Tunnelblick or OpenVPN Connect)
open my-laptop.ovpn`;

  ngOnInit(): void {
    this.seo.updateMeta({
      title: 'Getting Started',
      description:
        'Get CoreVPN up and running in minutes. Quick start guide for Docker deployment, Docker Compose setup, and connecting your first VPN client.',
      keywords: [
        'CoreVPN',
        'getting started',
        'installation',
        'Docker',
        'quick start',
        'VPN setup',
        'OpenVPN',
      ],
      canonicalUrl: 'https://quinnjr.github.io/corevpn/getting-started',
      ogType: 'article',
      section: 'Getting Started',
    });

    this.seo.addBreadcrumbSchema([
      { name: 'Home', url: '/' },
      { name: 'Getting Started', url: '/getting-started' },
    ]);

    this.seo.addHowToSchema(
      'How to Deploy CoreVPN with Docker',
      'Learn how to deploy CoreVPN VPN server using Docker in just a few steps.',
      [
        {
          name: 'Start CoreVPN with Docker Compose',
          text: 'In the repository\'s deploy directory, write a random COREVPN_ADMIN_PASSWORD to .env first (the web UI refuses to start until it is there), run docker compose run --rm corevpn-setup once, then docker compose up -d',
        },
        {
          name: 'Access the admin interface',
          text: 'Open http://localhost:8080 in your browser and sign in as admin with the password in .env',
        },
        {
          name: 'Generate client configuration',
          text: 'Navigate to Clients > Quick Generate to create a new VPN client and download the .ovpn file',
        },
        {
          name: 'Connect with OpenVPN client',
          text: 'Import the .ovpn file into your OpenVPN client and connect to the VPN server',
        },
      ],
      'PT5M'
    );

    this.seo.addTechArticleSchema(
      'Getting Started with CoreVPN',
      'Complete guide to deploying and configuring CoreVPN VPN server with Docker.',
      '2026-01-02'
    );
  }
}

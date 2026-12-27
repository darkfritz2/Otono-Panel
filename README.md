# Otono Panel v3 (formerly NimbusPanel)

A clean Go control-plane rewrite with **MariaDB as the only panel datastore** and an
embedded SPA. No SQLite.

![v3 dashboard](docs/screenshots/01-dashboard.png)

## Stack

- Go 1.27
- MariaDB 10.11+
- `database/sql` + `go-sql-driver/mysql`
- Argon2id password hashing
- MariaDB-backed sessions and CSRF tokens
- Embedded HTML/CSS/JS (no Node or frontend build)
- Hash-chained audit log

## Current scope

Implemented:

- Administrator login/logout/session/CSRF
- Dashboard inventory
- Accounts: list, create panel user + Linux user + account + primary site,
  suspend, unsuspend, terminate, notes, unsuspend protection
- Go agent over a root-owned Unix socket, allowlisted operations
- Account provisioning through the agent: `useradd`, home tree, quotas, index page
- Apache serves the sites by default; NGINX in front, LiteSpeed Enterprise and OpenLiteSpeed are selectable web stacks, engine selection,
  Several PHP versions, per-site PHP-FPM pools, php.ini and extension management
- PHP-FPM pool per account, `open_basedir`, Unix socket
- MariaDB/MySQL create/delete/password, remote grants,
  database sizes, phpMyAdmin and opt-in remote MySQL
- Packages: list/create/update/delete
- Nodes: list/create/update/delete/agent ping
- Sites: list/create/update/delete
- Brute-force protection: auth-layer failure windows, per-user/IP counters, CIDR allowlist and
  country policy with DB-IP Lite country lookup and manual overrides
- Per-account feature lists (`default`, `Mail Only`, `disabled`) with a
  global-disabled preset
- Incremental rsync hardlink snapshots plus portable tar/tar.gz
  archives; account/all/both MySQL modes; full and partial download wizard
- Backup restore through the agent with path-traversal checks; offsite uploads to
  S3, FTP, Google Drive, Rsync/SSH and WebDAV
- BIND DNS zones/records, DNSSEC inline signing, TSIG dynamic DNS and raw
  zone import/export
- API bearer tokens with SHA-256 storage and revocation
- Pure-FTPd virtual FTP accounts, jailed homes, settings and passive range
- Postfix virtual mail + Dovecot IMAP/POP3/SMTP AUTH, SMTP/IMAP TLS,
  DKIM/SPF/DMARC, mailbox quota and deletion
- Forwarders, Sieve filters/autoresponders, SpamAssassin, greylisting,
  archiving and BoxTrapper challenge/response
- AutoSSL scheduler, Let’s Encrypt HTTP-01 via certbot, manual certificate
  import and validated `/etc/otono/ssl` storage
- mTLS remote agent listener and TLS-routed node jobs
- Per-account cgroup v2 memory/CPU limits and chrooted SFTP-only SSH jail
- Admin and customer file managers with streaming upload/download and
  traversal/symlink protection; Directory Privacy and IP Blocker
- Cron Jobs manager with package limits
- Git deployment into account directories
- AWStats/Analog-style access-log statistics
- Per-account NGINX proxy cache
- cPanel UAPI backup transfer, inspect and restore-review workflow
- firewalld/CSF firewall management and TOTP two-factor authentication
- Node CPU/memory/disk metrics, monitoring events and alert thresholds
- Feature lists with package defaults, account overrides and effective-feature API
- Scoped bearer API tokens and a WHMCS server-module endpoint
- Customer portal: sites, file manager, metrics, databases, backups and 2FA
- Jobs worker, audit list and chain verification
- Settings in MariaDB

Release validation and known gaps: [docs/RELEASE_VALIDATION.md](docs/RELEASE_VALIDATION.md).
Security review remediation: [docs/SECURITY_REMEDIATION.md](docs/SECURITY_REMEDIATION.md).

Not fully validated in this build: real cPanel transfer, public ACME issuance,
live OLS/LSWS, and external S3/Drive/WebDAV/
Rsync destinations. MailScanner is installed by the agent when an
administrator turns it on; it is not bundled.

## Install

On a fresh AlmaLinux 10 server, as root:

```bash
curl -fsSL https://raw.githubusercontent.com/darkfritz2/otonopanel/main/deploy/get.sh | bash
```

It installs the newest signed release. From a copy of this source, `sudo deploy/install.sh` builds the
panel on the server instead.

Then sign in with the address and password it prints: a setup wizard asks what this server is for,
where DNS runs and how it is called, and installs the rest. `--all` or `--panel-only` with the other
options skips the wizard (docs/INSTALLATION.md).

It installs the service packages, creates the MariaDB database/user, creates
the `otono` service account, builds the control plane, agent and mail filter (or
installs signed release binaries with `OTONO_RELEASE_URL`), initializes agent TLS,
installs systemd units and opens the panel/firewall ports. The panels answer over
HTTPS on 2087 (administrator) and 2083 (account) with a self-signed certificate until
you install your own.

Secrets are generated unless supplied:

```bash
OTONO_DB_PASSWORD='...' \
OTONO_ADMIN_PASSWORD='...' \
OTONO_ADMIN_EMAIL='admin@example.com' \
OTONO_PUBLIC_URL='https://panel.example.com:2087' \
OTONO_ADMIN_ALLOW='203.0.113.0/24' \
deploy/install.sh
```

The generated administrator password is printed once and is not kept on the
server: the installer removes it from `/etc/otono/v3.env` once the panel has
started. There is no default password.

Preflight only:

```bash
deploy/install.sh --check
```

After installation:

```text
GET /api/health  → {"status":"ok","version":"3.0.0","database":true,"time":"..."}
                  status: ok, degraded, or recovery (MariaDB down)
```

HTTPS is on by default (`OTONO_TLS=1`); set `OTONO_TLS=0` only behind a
TLS-terminating proxy. See docs/INSTALLATION.md for the options.

## Build/test

```bash
deploy/release-check.sh   # tests, vet, gofmt, builds, JS and shell syntax, release key
```

Cross-compiling from Windows and agent tests on Linux: see AGENTS.md.

## Layout

```text
cmd/otonod/          HTTP control plane, worker, schedulers; `otono` command line
cmd/otono-agent/     privileged node agent
cmd/otono-mailfilter/ Postfix content filter, hands each mail to the agent
cmd/otono-release/   signs and checks release bundles
internal/api/         routes, auth, SPA embed
internal/api/web/     embedded SPA: app.js, one module per feature, one stylesheet per design
internal/agent/       the control plane's client for the agent
internal/worker/      queued agent jobs
internal/store/       MariaDB access, seed, audit; migrations in internal/store/migrations
internal/security/    Argon2id, tokens, audit hash
internal/oidc/        external sign-in (OpenID Connect)
internal/layout/      node-local flat-file config layout
internal/phprt/       PHP runtimes and their paths
internal/*sched/, internal/autossl/  schedulers: certificates, backups, detections, metrics, monitor, security, updates
internal/malware/, webpages/, notify/, webhooks/, selfupdate/, geoip/, config/  scan rules, standard pages, admin mail, webhooks, signed releases, country lookup, environment
deploy/               systemd, tmpfiles, installer
AGENTS.md             rules for coding agents: layout, trust boundaries, build, server tests
docs/ARCHITECTURE.md  dual-layer separation and config map
docs/CONFIG_LAYOUT.md exact /etc/otono layout
docs/PROVISIONING.md  account provisioning transaction and compensation
docs/ACCOUNT_LIFECYCLE.md account states, actions and consistency
docs/RESELLERS.md     reseller ownership, limits, IPs, nameservers
docs/MAIL.md          Postfix/Dovecot stack and virtual mail layout
docs/MAIL_FEATURES.md forwarders, Sieve, SpamAssassin, greylisting, archiving
docs/FTP.md           Pure-FTPd virtual users, jail and settings
docs/DNS.md           BIND zones, DNSSEC, dynamic DNS, raw editor
docs/TRANSLATIONS.md  interface languages: the files, the lookup, what stays English
docs/SSL.md           AutoSSL, ACME, manual import and certificate storage
docs/BRUTE_FORCE.md        auth brute force, counters, CIDR/country policy
docs/GEOIP.md         DB-IP country database, overrides and policy lookup
docs/WEB_SERVER.md    Apache backend, NGINX front, engine selection
docs/PHP.md           PHP versions, per-site FPM pools, php.ini and extensions
docs/DATABASES.md     MariaDB/MySQL, phpMyAdmin and remote access
docs/BACKUPS.md       incremental snapshots, retention and scheduling
docs/BACKUP_DESTINATIONS.md  S3, FTP, Drive, Rsync and WebDAV
docs/BACKUP_FORMAT.md        versioned snapshot manifest and tar layout
docs/FILE_MANAGER.md         account-scoped file browser and editor
docs/ISOLATION.md            cgroup v2 limits and SSH SFTP jail
docs/REMOTE_NODES.md         mTLS agents and node-routed jobs
docs/API_WHMCS.md            scoped API tokens and WHMCS actions
docs/ACCOUNT_ACCESS.md       extra users and API tokens of an account, external login (OpenID Connect)
docs/FEATURES.md            feature lists, package defaults and account overrides
docs/METRICS.md             node metrics, monitoring thresholds and events
docs/FIREWALL_2FA.md        firewalld/CSF firewall and TOTP 2FA
docs/MIGRATION.md           cPanel transfer, inspect and restore
docs/RELEASE_VALIDATION.md  integration matrix, defects fixed and RC gaps
docs/EMAIL_SUITE.md          Roundcube, CalDAV/CardDAV, queue, tracking
docs/INSTALLATION.md        installer, health check, CI and release gate
docs/DOMAINS.md             addon, subdomain, alias and redirect domains
docs/ACCOUNT_TOOLS.md       rename, convert an addon domain, bulk actions
docs/APPS.md                Node.js, Python, Ruby, WordPress and the app catalog
docs/CONTAINERS.md          containers and ready AI apps (rootless Podman)
docs/CRON.md                cron jobs
docs/GIT_DEPLOY.md          Git deployment
docs/WEB_PROTECTION.md      directory privacy and IP blocker
docs/NGINX_CACHE.md         per-account NGINX cache
docs/LITESPEED.md           LiteSpeed Enterprise web stack
docs/REDIS.md               Redis per account: own process, socket, memory limit
docs/STATS.md               website statistics
docs/EMAIL_TOOLS.md         domain forwarding, CSV import, archive
docs/MAIL_TOOLS.md          mail, file and log tools
docs/SERVER_ADMIN.md        server administration, tweak settings, panel designs
docs/IP_ADDRESSES.md        reserved addresses, moving the server to new addresses
docs/SERVER_TOOLS.md        server tools
docs/MONITOR.md             monitor and PHP tracing
docs/SECURITY_CENTER.md     security center and account resources
docs/SECURITY_TOOLS.md      WAF, OWASP rule set and its updates
docs/DETECTIONS.md          site-compromise detections
docs/MALWARE.md             malware scanner
docs/IMUNIFY.md             Imunify beside the panel
docs/WEBHOOKS.md            webhooks
docs/UPDATES.md             panel self-update
docs/RECOVERY.md            recovery mode when MariaDB is down
docs/MISSING.md             functions not built, known limits
docs/AUDIT-2026-12-09.md, docs/AUDIT-2026-12-20.md  code audits: fixed and open findings
```

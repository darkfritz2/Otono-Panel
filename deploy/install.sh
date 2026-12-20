#!/usr/bin/env bash
set -euo pipefail
# Otono Panel v3 installer for AlmaLinux 10.
#
# Usage:
#   ./deploy/install.sh                 # full install
#   ./deploy/install.sh --check         # preflight only
#   OTONO_INSTALL_PACKAGES=0 ./deploy/install.sh
#   OTONO_POSTGRES=1 ./deploy/install.sh   # also install PostgreSQL for customer databases
#   OTONO_RELEASE_URL=https://updates.example.com/otono ./deploy/install.sh
#                                         # signed release binaries instead of a Go build
#   OTONO_RELEASE_DIR=/root/release ./deploy/install.sh  # the same, from a local folder
#   OTONO_ADMIN_ALLOW="203.0.113.0/24 198.51.100.7" ./deploy/install.sh
#                                         # admin ports 2087/2089 only from these sources
#
# Secrets are generated unless supplied through the environment. No default
# administrator or database password is embedded in this script.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECK_ONLY=0
[[ "${1:-}" == "--check" ]] && CHECK_ONLY=1

log() { printf '\033[1;36m[otono]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[otono] error:\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root"
[[ -f /etc/almalinux-release ]] || log "warning: this installer targets AlmaLinux 10"

RELEASE_URL="${OTONO_RELEASE_URL:-}"
RELEASE_DIR="${OTONO_RELEASE_DIR:-}"
USE_RELEASE=0
[[ -n "$RELEASE_URL" || -n "$RELEASE_DIR" ]] && USE_RELEASE=1

if [[ $CHECK_ONLY -eq 1 ]]; then
  for cmd in go mysql httpd php-fpm postfix dovecot named rclone openssl rsync tar; do
    if command -v "$cmd" >/dev/null 2>&1; then log "ok: $cmd"; else log "missing: $cmd"; fi
  done
  exit 0
fi

DB_NAME="${OTONO_DB_NAME:-otono_v3}"
DB_USER="${OTONO_DB_USER:-otono}"
DB_PASS="${OTONO_DB_PASSWORD:-$(openssl rand -base64 30 | tr -dc 'A-Za-z0-9' | head -c 28)}"
ADMIN_PASS="${OTONO_ADMIN_PASSWORD:-$(openssl rand -base64 30 | tr -dc 'A-Za-z0-9' | head -c 24)}"
ADMIN_EMAIL="${OTONO_ADMIN_EMAIL:-admin@$(hostname -f 2>/dev/null || hostname)}"
[[ ${#ADMIN_PASS} -ge 16 ]] || die "OTONO_ADMIN_PASSWORD must be at least 16 characters"
PUBLIC_HOST="$(hostname -I | awk '{print $1}')"
# The panel ports speak HTTPS (a self-signed certificate until one is installed).
PUBLIC_URL="${OTONO_PUBLIC_URL:-https://${PUBLIC_HOST}:2087}"

PACKAGES=(
  curl jq tar rsync openssl ca-certificates policycoreutils policycoreutils-python-utils
  mariadb-server
  httpd mod_ssl nginx-filesystem php php-fpm php-cli php-mysqlnd php-mbstring php-gd php-xml php-zip php-json php-opcache php-intl php-bcmath
  postfix dovecot dovecot-pigeonhole
  bind bind-utils pure-ftpd rclone certbot
  firewalld
)
# PostgreSQL is only for customer databases (the panel uses MariaDB), so it is opt-in.
POSTGRES="${OTONO_POSTGRES:-0}"
[[ "$POSTGRES" == "1" ]] && PACKAGES+=(postgresql-server)
[[ $USE_RELEASE -eq 1 ]] || PACKAGES+=(go)

if [[ "${OTONO_INSTALL_PACKAGES:-1}" == "1" ]]; then
  log "enabling EPEL/CRB and installing packages"
  dnf install -y epel-release >/dev/null 2>&1 || true
  dnf config-manager --set-enabled crb >/dev/null 2>&1 || true
  dnf install -y "${PACKAGES[@]}" >/dev/null
  dnf install -y opendkim opendkim-tools phpMyAdmin >/dev/null 2>&1 || \
    log "warning: opendkim/phpMyAdmin not installed; mail DKIM or phpMyAdmin will be unavailable"
fi

if [[ $USE_RELEASE -eq 0 ]]; then
  # Checked after the package step, which installs Go on a fresh host.
  GO_BIN="$(command -v go || true)"
  [[ -n "$GO_BIN" ]] || die "Go is required (>= 1.27); install it or set PATH"
  log "Go: $("$GO_BIN" version | awk '{print $3}')"
fi

log "initializing services"
systemctl enable --now mariadb firewalld httpd php-fpm named postfix dovecot pure-ftpd
if [[ "$POSTGRES" == "1" ]]; then
  # initdb first: the postgresql unit refuses to start on an empty data directory.
  [[ -f /var/lib/pgsql/data/PG_VERSION ]] || postgresql-setup --initdb >/dev/null
  systemctl enable --now postgresql
fi

log "creating database"
mysql -uroot <<SQL
CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
ALTER USER '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'localhost';
FLUSH PRIVILEGES;
SQL

id otono >/dev/null 2>&1 || useradd --system --home-dir /opt/otono-v3 --shell /sbin/nologin otono
install -d -o root -g otono -m 0750 /opt/otono-v3
install -d -o root -g otono -m 0750 /etc/otono /etc/otono/accounts /etc/otono/nodes /etc/otono/mail /etc/otono/skeleton
install -d -o root -g root -m 0700 /etc/otono/ssl
# Web stack: Apache answers on 80/443 itself. NGINX + Apache can be chosen later under
# Server configuration -> Web server. The agent renders the Listen lines and the
# phpMyAdmin/webmail hosts when it starts.
[[ -f /etc/otono/web-stack ]] || echo apache > /etc/otono/web-stack
# Webmail answers on 2090 (Apache or NGINX): the web server domain may bind it.
semanage port -a -t http_port_t -p tcp 2090 2>/dev/null || true
install -d -o root -g otono -m 0750 /run/otono /var/lib/otono /var/log/otono /var/backups
install -d -o root -g nginx -m 0750 /var/cache/nginx
install -d -o nginx -g nginx -m 0750 /var/cache/nginx/otono
install -d -o root -g otono -m 0750 /var/backups/otono
install -d -o root -g otono -m 0750 /var/backups/otono/encrypted /var/backups/otono/archives /var/backups/otono/partials
install -m 0644 "${ROOT}/deploy/otono-tmpfiles.conf" /etc/tmpfiles.d/otono.conf
systemd-tmpfiles --create /etc/tmpfiles.d/otono.conf

cp -a "${ROOT}/." /opt/otono-v3/
# Root's: root runs the scripts in deploy/, so the panel's own user must not be able to change
# them. otonod writes only to these three folders.
chown -R -h root:otono /opt/otono-v3
chmod -R g-w,o-w /opt/otono-v3
chmod 0750 /opt/otono-v3
for dir in state panel-tls lsadmin-gate; do
  install -d -o otono -g otono -m 0700 "/opt/otono-v3/${dir}"
  chown -R -h otono:otono "/opt/otono-v3/${dir}"
done
if [[ $USE_RELEASE -eq 1 ]]; then
  log "installing signed release binaries"
  # A new root-only folder, never a fixed name in /tmp: on a second run a local user could
  # have made that folder first and put a binary of their own in it.
  STAGE=$(mktemp -d /root/otono-install.XXXXXX)
  bash "${ROOT}/deploy/release-verify.sh" "${RELEASE_DIR:-$RELEASE_URL}" "$STAGE"
  for bin in otonod otono-agent otono-mailfilter; do
    [[ -f "${STAGE}/${bin}" ]] || continue # otono-mailfilter is optional in a bundle
    install -m 0755 "${STAGE}/${bin}" "/usr/local/bin/${bin}"
  done
  rm -rf "$STAGE"
else
  log "building from source"
  cd /opt/otono-v3
  export GOTOOLCHAIN=auto
  # Built by user otono in a new folder only it can enter (see the release branch above).
  STAGE=$(sudo -u otono mktemp -d /tmp/otono-build.XXXXXX)
  for bin in otonod otono-agent otono-mailfilter; do
    sudo -u otono env GOTOOLCHAIN=auto GOCACHE="${STAGE}/gocache" GOMODCACHE="${STAGE}/gomod" go build -o "${STAGE}/${bin}" "./cmd/${bin}"
    install -m 0755 "${STAGE}/${bin}" "/usr/local/bin/${bin}"
  done
  chmod -R u+w "$STAGE" && rm -rf "$STAGE" # the module cache is read-only
fi

# `otono api ...`: the command line is otonod itself (cmd/otonod/cli.go).
ln -sfn /usr/local/bin/otonod /usr/local/bin/otono

log "agent TLS"
bash "${ROOT}/deploy/agent-tls-init.sh"

cat > /etc/otono/v3.env <<EOF
OTONO_ADDR=0.0.0.0:2087
OTONO_USER_ADDR=0.0.0.0:2083
OTONO_LSADMIN_ADDR=0.0.0.0:2089
OTONO_DB_DSN=${DB_USER}:${DB_PASS}@tcp(127.0.0.1:3306)/${DB_NAME}?parseTime=true&charset=utf8mb4&collation=utf8mb4_unicode_ci&loc=UTC
OTONO_PUBLIC_URL=${PUBLIC_URL}
OTONO_TLS=1
OTONO_ADMIN_PASSWORD=${ADMIN_PASS}
OTONO_ADMIN_EMAIL=${ADMIN_EMAIL}
OTONO_COMPANY=Otono Hosting
OTONO_GEOIP_DB=/var/lib/otono/geoip/dbip-country-lite.mmdb
EOF
chown root:otono /etc/otono/v3.env
chmod 0640 /etc/otono/v3.env

cp "${ROOT}/deploy/otonod.service" /etc/systemd/system/otonod.service
cp "${ROOT}/deploy/otono-agent.service" /etc/systemd/system/otono-agent.service
systemctl daemon-reload
systemctl enable --now otono-agent otonod

# The administrator password is needed only to create the first administrator. Once the
# panel answers, it is removed from v3.env so it is not kept on disk (it is printed below).
for _ in $(seq 1 30); do
  curl -fsk https://127.0.0.1:2087/api/health >/dev/null 2>&1 && break
  sleep 2
done
if curl -fsk https://127.0.0.1:2087/api/health >/dev/null 2>&1; then
  sed -i '/^OTONO_ADMIN_PASSWORD=/d' /etc/otono/v3.env
else
  log "warning: the panel did not answer; OTONO_ADMIN_PASSWORD stays in /etc/otono/v3.env until it starts once"
fi

log "firewall"
# The account panel (2083) is for customers anywhere. The administrator panel (2087) and the
# LiteSpeed WebAdmin gate (2089) are opened only to OTONO_ADMIN_ALLOW when it is set.
firewall-cmd --permanent --add-port=2083/tcp >/dev/null
if [[ -n "${OTONO_ADMIN_ALLOW:-}" ]]; then
  for src in ${OTONO_ADMIN_ALLOW}; do
    [[ "$src" =~ ^[0-9a-fA-F:.]+(/[0-9]{1,3})?$ ]] || die "OTONO_ADMIN_ALLOW: bad address $src"
    family=ipv4
    [[ "$src" == *:* ]] && family=ipv6
    for port in 2087 2089; do
      firewall-cmd --permanent --add-rich-rule="rule family=${family} source address=${src} port port=${port} protocol=tcp accept" >/dev/null
    done
  done
else
  firewall-cmd --permanent --add-port=2087/tcp >/dev/null
  firewall-cmd --permanent --add-port=2089/tcp >/dev/null
  log "warning: 2087/2089 are open to every address; set OTONO_ADMIN_ALLOW or add Host Access rules"
fi
firewall-cmd --permanent --add-service=http >/dev/null
firewall-cmd --permanent --add-service=https >/dev/null
firewall-cmd --reload >/dev/null

# phpMyAdmin, webmail and the catch-all hosts come from the agent for every web stack
# (00-otono-stack.conf in /etc/httpd/conf.d, and in /etc/nginx/conf.d with NGINX in front).

echo
echo "Otono Panel v3: ${PUBLIC_URL}"
echo "Administrator:  admin"
echo "Password:       ${ADMIN_PASS}   (shown once; not stored on the server)"
echo "Certificate:    self-signed; set OTONO_TLS_CERT/OTONO_TLS_KEY in /etc/otono/v3.env for your own"
echo
echo "Post-install:"
echo "  1. configure mail/DNS/FTP modules from the panel or module docs"
echo "  2. run deploy/install.sh --check on the node at any time"
echo "  3. keep /etc/otono/backup.key and /etc/otono/agent-tls safe"

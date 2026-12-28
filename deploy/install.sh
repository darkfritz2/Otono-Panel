#!/usr/bin/env bash
set -euo pipefail
# Otono Panel v3 installer for AlmaLinux 10.
#
# Usage:
#   ./deploy/install.sh                 # the panel alone; its setup wizard asks for the rest at
#                                         # the first sign-in in the browser
#   ./deploy/install.sh --check         # preflight only
#   ./deploy/install.sh --packages      # print the packages this server needs, change nothing
#
# Without the wizard, on a first install (--all or --panel-only, the others as needed):
#   --all                                 # everything on this server: web, mail, DNS, FTP, databases
#   --panel-only                          # the panel without mailboxes, DNS and FTP: accounts go to
#                                         # other servers (Servers > Add server)
#   --account-servers=203.0.113.7,203.0.113.8  # with --panel-only: the Servers page then has a
#                                         # command for each
#   --dns=local                           # the servers that hold the accounts answer DNS: port 53 is
#                                         # opened there
#   --dns-servers=203.0.113.5,203.0.113.6 # DNS on these servers: the Servers page then has a command
#                                         # for each
#   --hostname=panel.example.com          # the server's name
#   --email=admin@example.com             # the administrator's address
#
#   OTONO_INSTALL_PACKAGES=0 ./deploy/install.sh
#   OTONO_RELEASE_URL=https://updates.example.com/otono ./deploy/install.sh
#                                         # signed release binaries instead of a Go build
#   OTONO_RELEASE_DIR=/root/release ./deploy/install.sh  # the same, from a local folder
#   OTONO_ADMIN_ALLOW="203.0.113.0/24 198.51.100.7" ./deploy/install.sh
#                                         # admin ports 2087/2089 only from these sources
#
# Safe to run again. After a run that stopped half way it goes on with the same passwords. On a
# panel that already works it only adds missing packages and installs the new files and binaries
# (deploy.sh: with a database dump and a rollback): passwords, v3.env, the services' state and
# the firewall stay as they are (OTONO_ADMIN_ALLOW, when given, is still applied).
#
# Secrets are generated unless supplied through the environment. No default
# administrator or database password is embedded in this script.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHECK_ONLY=0 LIST_PACKAGES=0 PANEL_ONLY=0 ALL=0
DNS_CHOSEN=0 DNS_SERVERS="" ACCOUNT_SERVERS="" NEW_HOSTNAME="" NEW_EMAIL=""
usage="usage: install.sh [--check | --packages] [--all | --panel-only [--account-servers=IP,IP,...]]
  [--dns=local | --dns-servers=IP,IP,...] [--hostname=NAME] [--email=ADDRESS]
Without --all or --panel-only the setup wizard asks at the first sign-in."
for option in "$@"; do
  case "$option" in
    --check) CHECK_ONLY=1 ;;
    --packages) LIST_PACKAGES=1 ;;
    --all) ALL=1 ;;
    --panel-only) PANEL_ONLY=1 ;;
    --account-servers=?*) ACCOUNT_SERVERS="${option#*=}" ;;
    --hostname=?*) NEW_HOSTNAME="${option#*=}" ;;
    --email=?*) NEW_EMAIL="${option#*=}" ;;
    --dns=local) DNS_CHOSEN=1 ;;
    --dns-servers=?*) DNS_CHOSEN=1 DNS_SERVERS="${option#*=}" ;;
    *) echo "$usage" >&2; exit 1 ;;
  esac
done

log() { printf '\033[1;36m[otono]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[otono] error:\033[0m %s\n' "$*" >&2; exit 1; }

# What this kind of server needs (PANEL_ONLY, DNS_ONLY). An update from the panel installs what a new
# release adds here (cmd/otono-agent/release_system.go), so a package goes into this list only.
package_list() {
  if [[ $DNS_ONLY -eq 1 ]]; then
    PACKAGES=(curl jq tar rsync openssl ca-certificates policycoreutils policycoreutils-python-utils bind bind-utils firewalld)
    return
  fi
  # PHP stays on a server for the panel only: its versions and settings are the list the other servers follow.
  PACKAGES=(
    curl jq tar rsync openssl ca-certificates policycoreutils policycoreutils-python-utils
    mariadb-server
    httpd mod_ssl nginx-filesystem php php-fpm php-cli php-mysqlnd php-mbstring php-gd php-xml php-zip php-json php-opcache php-intl php-bcmath php-soap php-sodium
    postfix
    bind-utils rclone certbot nfs-utils
    firewalld
  )
  [[ $PANEL_ONLY -eq 1 ]] || PACKAGES+=(dovecot dovecot-pigeonhole bind pure-ftpd)
}
if [[ $LIST_PACKAGES -eq 1 ]]; then
  DNS_ONLY=0
  [[ ! -f /etc/otono/dns-only ]] || DNS_ONLY=1
  # With --all or --panel-only: the list of that kind of server.
  [[ $ALL -eq 1 ]] || ! grep -qs '^OTONO_PANEL_ONLY=1' /etc/otono/v3.env || PANEL_ONLY=1
  package_list
  printf '%s\n' "${PACKAGES[@]}"
  exit 0
fi

[[ $EUID -eq 0 ]] || die "run as root"
[[ -f /etc/almalinux-release ]] || log "warning: this installer targets AlmaLinux 10"

# OTONO_NODE=1: a server that joins a panel on another machine (join.sh sets it). It gets the
# same packages and services and the agent, but no panel and no panel database; the agent
# program comes from the panel, next to this script in ../bin.
NODE="${OTONO_NODE:-0}"
[[ "$NODE" == 1 || "$(cat /etc/otono/role 2>/dev/null)" != node ]] ||
  die "this server is a node of a panel on another machine: a panel cannot be installed over it"
# OTONO_DNS_ONLY=1 (join.sh too): that server only answers DNS. A name server and the agent, no more.
DNS_ONLY=0
[[ "$NODE" != 1 ]] || DNS_ONLY="${OTONO_DNS_ONLY:-0}"
if [[ "$NODE" == 1 ]]; then
  [[ $DNS_CHOSEN -eq 0 ]] || die "where DNS runs is chosen in the panel for a server that joins one"
  [[ $ALL -eq 0 && -z "$ACCOUNT_SERVERS$NEW_HOSTNAME$NEW_EMAIL" ]] || die "a server that joins a panel takes no options"
  [[ $PANEL_ONLY -eq 0 ]] || die "a server that joins a panel hosts accounts: leave out --panel-only"
  [[ ! -f /etc/otono/v3.env ]] || die "this server runs a panel of its own: it cannot join another one"
  [[ -f "${ROOT}/bin/otono-agent" ]] || die "the agent program is missing in ${ROOT}/bin: start again with the command from the panel"
fi

RELEASE_URL="${OTONO_RELEASE_URL:-}"
RELEASE_DIR="${OTONO_RELEASE_DIR:-}"
USE_RELEASE=0
[[ -n "$RELEASE_URL" || -n "$RELEASE_DIR" ]] && USE_RELEASE=1

if [[ $CHECK_ONLY -eq 1 ]]; then
  hosting="dovecot named"
  if grep -qs '^OTONO_PANEL_ONLY=1' /etc/otono/v3.env; then hosting=""; fi
  programs="go mysql httpd php-fpm postfix $hosting rclone openssl rsync tar"
  [[ ! -f /etc/otono/dns-only ]] || programs="named openssl rsync tar"
  for cmd in $programs; do
    if command -v "$cmd" >/dev/null 2>&1; then log "ok: $cmd"; else log "missing: $cmd"; fi
  done
  exit 0
fi

# The agent rolls a web stack switch back when it is restarted half way.
[[ ! -e /var/lib/otono/webstack/in-progress ]] || die "a web stack switch is running: wait for it to end"

# What this script uses before its package step. A minimal system (a cloud image, a container) lacks some of them.
if [[ "${OTONO_INSTALL_PACKAGES:-1}" == "1" ]]; then
  for tool in openssl:openssl hostname:hostname awk:gawk ss:iproute sudo:sudo; do
    command -v "${tool%%:*}" >/dev/null || dnf install -y -q "${tool#*:}" >/dev/null
  done
fi

ENV_FILE=/etc/otono/v3.env
random() { openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | cut -c "1-$1"; }
# The settings of an earlier run, so that the database keeps the password the panel knows.
env_value() { [[ ! -f "$ENV_FILE" ]] || sed -n "s/^$1=//p" "$ENV_FILE" | head -n 1 | sed "s/^[\"']//; s/[\"']\$//"; }
DSN="$(env_value OTONO_DB_DSN)"
# --- what this server is for ---
# WIZARD=1: only the panel is installed, as with --panel-only, and its setup wizard asks for the rest.
[[ $ALL -eq 0 || $PANEL_ONLY -eq 0 ]] || die "--all and --panel-only exclude each other"
[[ -z "$ACCOUNT_SERVERS" || $PANEL_ONLY -eq 1 ]] || die "--account-servers goes with --panel-only"
[[ $DNS_CHOSEN -eq 0 || $((ALL + PANEL_ONLY)) -eq 1 || "$NODE" == 1 || -n "$DSN" ]] ||
  die "say what this server is for as well: --all or --panel-only. Without any of these the setup wizard asks in the browser"
ASKED_ALL=$ALL ASKED_PANEL_ONLY=$PANEL_ONLY WIZARD=0
# Holds the choice until v3.env is written, for a run that stops while it installs packages.
CHOICE_FILE=/etc/otono/install-choice
if [[ "$NODE" != 1 ]]; then
  if [[ -n "$DSN" ]]; then # v3.env keeps it: a later run without options must not bring other services in
    PANEL_ONLY="$(env_value OTONO_PANEL_ONLY)" PANEL_ONLY="${PANEL_ONLY:-0}"
    [[ "$(env_value OTONO_SETUP)" != wizard ]] || WIZARD=1
  elif [[ $((ALL + PANEL_ONLY)) -eq 0 ]]; then
    chosen() { [[ ! -f "$CHOICE_FILE" ]] || sed -n "s/^$1=//p" "$CHOICE_FILE"; }
    case "$(chosen mode)" in
      all) ;;
      panel-only) PANEL_ONLY=1 ;;
      *) WIZARD=1 PANEL_ONLY=1 ;;
    esac
    if [[ $WIZARD -eq 0 ]]; then
      ACCOUNT_SERVERS="$(chosen account-servers)" DNS_SERVERS="$(chosen dns-servers)" DNS_CHOSEN="$(chosen dns)"
    fi
    NEW_EMAIL="${NEW_EMAIL:-$(chosen email)}"
  fi
fi
if [[ -n "$DSN" ]]; then
  [[ "$DSN" =~ ^([A-Za-z0-9_]+):(.+)@tcp\((127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?\)/([A-Za-z0-9_]+)(\?.*)?$ ]] ||
    die "cannot read OTONO_DB_DSN in $ENV_FILE, or its database is on another server: this script installs a panel with a local one"
  DB_USER="${BASH_REMATCH[1]}" DB_PASS="${BASH_REMATCH[2]}" DB_NAME="${BASH_REMATCH[5]}"
  [[ "${OTONO_DB_PASSWORD:-$DB_PASS}" == "$DB_PASS" && "${OTONO_DB_NAME:-$DB_NAME}" == "$DB_NAME" && "${OTONO_DB_USER:-$DB_USER}" == "$DB_USER" ]] ||
    die "OTONO_DB_* differs from $ENV_FILE, which an earlier run wrote: leave it out, or change that file first"
else
  DB_NAME="${OTONO_DB_NAME:-otono_v3}"
  DB_USER="${OTONO_DB_USER:-otono}"
  DB_PASS="${OTONO_DB_PASSWORD:-$(random 28)}"
fi
[[ "$DB_NAME" =~ ^[A-Za-z0-9_]+$ && "$DB_USER" =~ ^[A-Za-z0-9_]+$ ]] || die "OTONO_DB_NAME and OTONO_DB_USER: letters, digits and _ only"
ADMIN_PASS="${OTONO_ADMIN_PASSWORD:-$(env_value OTONO_ADMIN_PASSWORD)}"
ADMIN_PASS="${ADMIN_PASS:-$(random 24)}"
ADMIN_EMAIL="${OTONO_ADMIN_EMAIL:-admin@$(hostname -f 2>/dev/null || hostname)}"
if [[ -n "$NEW_EMAIL" ]]; then
  [[ "$NEW_EMAIL" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || die "--email: $NEW_EMAIL is not an e-mail address"
  ADMIN_EMAIL="$NEW_EMAIL"
fi
if [[ -n "$NEW_HOSTNAME" ]]; then
  NEW_HOSTNAME="${NEW_HOSTNAME,,}"
  [[ ${#NEW_HOSTNAME} -le 253 && "$NEW_HOSTNAME" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$ ]] ||
    die "--hostname must be a full name such as panel.example.com"
  [[ -n "$NEW_EMAIL${OTONO_ADMIN_EMAIL:-}" ]] || ADMIN_EMAIL="admin@$NEW_HOSTNAME"
fi
# The same command again after a run that stopped half way is fine.
if [[ -n "$DSN" ]]; then
  [[ -z "$ACCOUNT_SERVERS" || "$ACCOUNT_SERVERS" == "$(env_value OTONO_ACCOUNT_SERVERS)" ]] &&
    [[ -z "$NEW_HOSTNAME" || "$NEW_HOSTNAME" == "$(hostname -f 2>/dev/null || hostname)" ]] &&
    [[ -z "$NEW_EMAIL" || "$NEW_EMAIL" == "$(env_value OTONO_ADMIN_EMAIL)" ]] ||
    die "--account-servers, --hostname and --email are for a first install: change these in the panel"
  NEW_HOSTNAME=""
fi
[[ ${#ADMIN_PASS} -ge 16 ]] || die "OTONO_ADMIN_PASSWORD must be at least 16 characters"
# Both go into v3.env, the first into SQL as well.
for value in "$DB_PASS" "$ADMIN_PASS"; do
  [[ ! "$value" =~ [[:space:]\'\"\\] ]] || die "a password with a space, a quote or a backslash cannot be used here"
done
for src in ${OTONO_ADMIN_ALLOW:-}; do
  [[ "$src" =~ ^[0-9a-fA-F:.]+(/[0-9]{1,3})?$ ]] || die "OTONO_ADMIN_ALLOW: bad address $src"
done
PUBLIC_HOST="$(hostname -I | awk '{print $1}')"
# The panel ports speak HTTPS (a self-signed certificate until one is installed).
PUBLIC_URL="${OTONO_PUBLIC_URL:-https://${PUBLIC_HOST}:2087}"

# --- where DNS runs ---
# "local": this server answers for the domains. Separate servers: each gets one command from the
# panel's Servers page and then copies the zones by itself.
valid_ip() { # valid_ip ADDRESS [internal]: a public address, or with "internal" also a private one
  local part groups
  if [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    for part in "${BASH_REMATCH[@]:1}"; do [[ $((10#$part)) -le 255 && ("$part" == 0 || "$part" != 0*) ]] || return 1; done
    [[ ! "$1" =~ ^(0|127|169\.254|22[4-9]|2[3-5][0-9])\. ]] || return 1
    [[ "${2:-}" == internal || ! "$1" =~ ^(10|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\. ]]
  else
    # Not with getent: it knows no IPv6 address on a server that has none itself.
    [[ "$1" =~ ^[0-9a-fA-F]{1,4}(::?[0-9a-fA-F]{1,4})*(::)?$ && "$1" != *::*::* && ! "$1" =~ ^[fF][eEfF] ]] || return 1
    [[ "${2:-}" == internal || ! "$1" =~ ^[fF][cCdD] ]] || return 1
    groups="${1//[^:]/}" # its colons
    if [[ "$1" == *::* ]]; then [[ ${#groups} -le 7 ]]; else [[ ${#groups} -eq 7 ]]; fi
  fi
}
# check_servers OPTION LIST TAKEN MAX [internal]: stops at an address that cannot be used.
check_servers() {
  local ip seen="$3" list
  IFS=, read -r -a list <<<"$2"
  [[ ${#list[@]} -le $4 ]] || die "$1: at most $4 servers"
  for ip in "${list[@]}"; do
    valid_ip "$ip" "${5:-}" || die "$1: $ip is not a$([[ "${5:-}" == internal ]] && echo "n" || echo " public") IP address"
    [[ " $(hostname -I) " != *" $ip "* ]] || die "$1: $ip is this server"
    [[ ",$seen," != *",$ip,"* ]] || die "$1: $ip is there twice"
    seen+=",$ip"
  done
}
if [[ -n "$DSN" ]]; then
  [[ -z "$DNS_SERVERS" || "$DNS_SERVERS" == "$(env_value OTONO_DNS_SERVERS)" ]] ||
    die "this panel is installed already: add a DNS server on its Servers page (Add server, DNS only)"
  DNS_SERVERS="$(env_value OTONO_DNS_SERVERS)" # for a run that goes on after one that stopped
  ACCOUNT_SERVERS="$(env_value OTONO_ACCOUNT_SERVERS)"
fi
[[ -z "$ACCOUNT_SERVERS" ]] || check_servers --account-servers "$ACCOUNT_SERVERS" "" 50 internal
[[ -z "$DNS_SERVERS" ]] || check_servers --dns-servers "$DNS_SERVERS" "$ACCOUNT_SERVERS" 19

package_list
BASE_SERVICES=(httpd php-fpm postfix) HOSTING_SERVICES=()
[[ $PANEL_ONLY -eq 1 ]] || HOSTING_SERVICES=(named dovecot pure-ftpd)
[[ $DNS_ONLY -eq 0 ]] || BASE_SERVICES=() HOSTING_SERVICES=(named)
[[ $USE_RELEASE -eq 1 || "$NODE" == 1 ]] || PACKAGES+=(go)

FW_RUNNING=0
systemctl is-active --quiet firewalld && FW_RUNNING=1
# Now and after a reload. Without "--reload": that would drop rules somebody added by hand for now.
fw() {
  if [[ $FW_RUNNING -eq 1 ]]; then
    firewall-cmd "$@" >/dev/null && firewall-cmd --permanent "$@"
  else
    firewall-offline-cmd "$@"
  fi
}
# The ports sshd is set to, the ones it listens on, and the one this session came in on.
ssh_ports() {
  {
    sshd -T 2>/dev/null | awk '$1 == "port" {print $2} $1 == "listenaddress" {n = split($2, a, ":"); print a[n]}' || true
    ss -Hltnp 2>/dev/null | awk '/"sshd"/ && $4 !~ /^(127\.|\[::1\])/ {n = split($4, a, ":"); print a[n]}' || true
    systemctl show -p Listen --value sshd.socket 2>/dev/null | sed -n 's/.*[^0-9]\([0-9]\{1,5\}\) (Stream).*/\1/p; s/^\([0-9]\{1,5\}\) (Stream).*/\1/p' || true
    awk '{print $4}' <<<"${SSH_CONNECTION:-}"
  } | grep -xE '[0-9]{1,5}' | sort -un || true
}
# firewalld lets in port 22 only: turning it on must not lock out an SSH port of its own.
# One that already runs is the administrator's, and SSH works through it.
open_ssh_ports() {
  [[ $FW_RUNNING -eq 0 ]] || return 0
  local port ports
  ports="$(ssh_ports)"
  for port in $ports; do
    log "SSH port ${port} stays open"
    if [[ "$port" == 22 ]]; then fw --add-service=ssh; else fw --add-port="${port}/tcp"; fi
  done
  [[ -n "$ports" ]] || log "warning: no SSH server found, so no SSH port was opened in the firewall"
}

# Before any package: a panel that works keeps the services it has.
if [[ $ASKED_PANEL_ONLY -eq 1 && -n "$DSN" && $PANEL_ONLY -ne 1 ]]; then
  die "this server was installed with all services: --panel-only is for a new server. To keep accounts off this one, use the switch on the Servers page"
fi
if [[ $ASKED_ALL -eq 1 && -n "$DSN" && $PANEL_ONLY -eq 1 ]]; then
  die "this server has the panel only: run this without --all, then use Servers > Host accounts here too (or the setup wizard, when it is still open)"
fi
if [[ "$NODE" != 1 && -z "$DSN" ]]; then
  choice=all
  [[ $PANEL_ONLY -eq 0 ]] || choice=panel-only
  [[ $WIZARD -eq 0 ]] || choice=wizard
  case "$choice" in
    all) log "installing the panel and all services" ;;
    panel-only) log "installing a server for the panel only" ;;
    wizard) log "installing the panel; its setup wizard asks for the rest in the browser" ;;
  esac
  install -d -m 0750 /etc/otono
  printf 'mode=%s\naccount-servers=%s\ndns=%s\ndns-servers=%s\nemail=%s\n' \
    "$choice" "$ACCOUNT_SERVERS" "$DNS_CHOSEN" "$DNS_SERVERS" "$NEW_EMAIL" > "$CHOICE_FILE"
fi

if [[ -n "$NEW_HOSTNAME" ]]; then
  hostnamectl set-hostname "$NEW_HOSTNAME"
  # As the panel does it (network.hostname): the name maps to this server's address.
  hosts="$(grep -v '# otono-hostname$' /etc/hosts || true)"
  printf '%s\n%s %s %s # otono-hostname\n' "$hosts" "$PUBLIC_HOST" "$NEW_HOSTNAME" "${NEW_HOSTNAME%%.*}" > /etc/hosts
fi

if [[ "${OTONO_INSTALL_PACKAGES:-1}" == "1" ]]; then
  log "enabling EPEL/CRB and installing packages"
  # Only what is missing: "dnf install" of a package that is there updates it (MariaDB, PHP, ...).
  install_missing() {
    local pkg missing=()
    for pkg in "$@"; do
      # A newer MariaDB (the panel's upgrade) has another package name and conflicts with this one.
      [[ "$pkg" != mariadb-server || ! -e /usr/libexec/mariadbd ]] || continue
      rpm -q --whatprovides "$pkg" >/dev/null 2>&1 || missing+=("$pkg")
    done
    [[ ${#missing[@]} -eq 0 ]] || dnf install -y "${missing[@]}" >/dev/null
  }
  install_missing epel-release 2>/dev/null || true
  dnf config-manager --set-enabled crb >/dev/null 2>&1 || true
  FW_NEW=0
  rpm -q firewalld >/dev/null 2>&1 || FW_NEW=1
  install_missing "${PACKAGES[@]}"
  # At once: the package turns firewalld on at the next boot, also when this run stops before that.
  [[ $FW_NEW -eq 0 ]] || open_ssh_ports
  [[ $PANEL_ONLY -eq 1 || $DNS_ONLY -eq 1 ]] || install_missing opendkim opendkim-tools phpMyAdmin 2>/dev/null || \
    log "warning: opendkim/phpMyAdmin not installed; mail DKIM or phpMyAdmin will be unavailable"
fi

if [[ $USE_RELEASE -eq 0 && "$NODE" != 1 ]]; then
  # Checked after the package step, which installs Go on a fresh host.
  GO_BIN="$(command -v go || true)"
  [[ -n "$GO_BIN" ]] || die "Go is required (>= 1.27); install it or set PATH"
  log "Go: $("$GO_BIN" version | awk '{print $3}')"
fi

[[ $DNS_ONLY -eq 1 ]] || systemctl enable --now mariadb
# A panel user exists only after otonod ran once: from then on this is an update.
# Errors stop the script: a database that does not answer must not pass for an empty one.
USERS=0
if [[ $DNS_ONLY -eq 0 && "$(mysql -uroot -N -B -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='${DB_NAME}' AND table_name='users'")" != 0 ]]; then
  USERS="$(mysql -uroot -N -B -e "SELECT COUNT(*) FROM \`${DB_NAME}\`.users")"
fi
INSTALLED=0
[[ "$NODE" != 1 || "$USERS" == 0 ]] || die "the database ${DB_NAME} on this server holds a panel: it cannot join another one"
if [[ "$USERS" != 0 ]]; then
  [[ -n "$DSN" ]] || die "the database ${DB_NAME} holds a panel, but $ENV_FILE is gone: put /etc/otono back from a panel backup first"
  INSTALLED=1
  log "this server has a working panel: updating it; passwords, settings and services stay"
fi

STAGE=""
UNITS="$(mktemp -d /root/otono-units.XXXXXX)"
trap 'rm -rf "$UNITS"; [[ -z "$STAGE" ]] || { chmod -R u+w "$STAGE"; rm -rf "$STAGE"; }' EXIT # the Go module cache is read-only
if [[ $USE_RELEASE -eq 1 && "$NODE" != 1 ]]; then
  log "checking signed release binaries"
  # A new root-only folder, never a fixed name in /tmp: on a second run a local user could
  # have made that folder first and put a binary of their own in it.
  STAGE=$(mktemp -d /root/otono-install.XXXXXX)
  bash "${ROOT}/deploy/release-verify.sh" "${RELEASE_DIR:-$RELEASE_URL}" "$STAGE"
  if [[ $INSTALLED -eq 1 ]]; then
    # Before a file of the panel is touched: an older otonod starts on a newer database (it
    # leaves out the migrations it does not know) and works with tables it does not understand.
    # shortcut: a panel that does not answer is not held back, until otonod can print its version without running.
    HEALTH_URL="https://127.0.0.1:$(env_value OTONO_ADDR | sed 's/.*://')/api/health"
    [[ "$(env_value OTONO_TLS)" != 0 ]] || HEALTH_URL="${HEALTH_URL/https/http}"
    [[ "$HEALTH_URL" != *1:/* ]] || HEALTH_URL="${HEALTH_URL/1:/1:2087}" # no OTONO_ADDR: the default port
    running="$(curl -sk --max-time 5 "$HEALTH_URL" 2>/dev/null | jq -r '.version // empty' 2>/dev/null || true)"
    release="$(cat "$STAGE/version" 2>/dev/null || true)"
    semver='^[0-9]+\.[0-9]+\.[0-9]+$'
    if [[ "$running" =~ $semver && "$release" =~ $semver && "$running" != "$release" &&
      "$(printf '%s\n%s\n' "$running" "$release" | sort -V | tail -n 1)" == "$running" ]]; then
      die "this panel runs $running and the release is $release, which is older: the panel was not changed. To go back to an older version, restore the panel's backup from before the update"
    fi
  fi
fi

id otono >/dev/null 2>&1 || useradd --system --home-dir /opt/otono-v3 --shell /sbin/nologin otono
install -d -o root -g otono -m 0750 /opt/otono-v3 /etc/otono

if [[ $INSTALLED -eq 0 ]]; then
  install -d -o root -g otono -m 0750 /etc/otono /etc/otono/accounts /etc/otono/nodes /etc/otono/mail /etc/otono/skeleton
  install -d -o root -g root -m 0700 /etc/otono/ssl
  # The agent reads it when it starts (dns_only.go).
  if [[ $DNS_ONLY -eq 1 ]]; then touch /etc/otono/dns-only; else rm -f /etc/otono/dns-only; fi
  # Web stack: Apache answers on 80/443 itself. NGINX + Apache can be chosen later under
  # Server configuration -> Web server. The agent renders the Listen lines and the
  # phpMyAdmin/webmail hosts when it starts.
  install -d -o root -g otono -m 0750 /run/otono /var/lib/otono /var/log/otono /var/backups
  if [[ $DNS_ONLY -eq 0 ]]; then
    [[ -f /etc/otono/web-stack ]] || echo apache > /etc/otono/web-stack
    # Webmail answers on 2090 (Apache or NGINX): the web server domain may bind it.
    semanage port -a -t http_port_t -p tcp 2090 2>/dev/null || true
    install -d -o root -g nginx -m 0750 /var/cache/nginx
    install -d -o nginx -g nginx -m 0750 /var/cache/nginx/otono
    # Port 25 takes no mail password without TLS. Not where people sign in to mail already (a node
    # that joins again): their devices would stop sending, and off may be the administrator's choice.
    if [[ "$(postconf -h smtpd_sasl_auth_enable)" != yes ]]; then
      postconf -e smtpd_tls_auth_only=yes
    fi
  fi
  install -d -o root -g otono -m 0750 /var/backups/otono
  install -d -o root -g otono -m 0750 /var/backups/otono/encrypted /var/backups/otono/archives /var/backups/otono/partials
fi
install -m 0644 "${ROOT}/deploy/otono-tmpfiles.conf" /etc/tmpfiles.d/otono.conf
systemd-tmpfiles --create /etc/tmpfiles.d/otono.conf

if [[ $INSTALLED -eq 0 && "$NODE" != 1 ]]; then
  # Before the database gets the password: a run that stops after this line goes on with it.
  if [[ -z "$DSN" ]]; then
    (
      umask 077
      cat > "${ENV_FILE}.new" <<EOF
OTONO_ADDR=0.0.0.0:2087
OTONO_USER_ADDR=0.0.0.0:2083
OTONO_LSADMIN_ADDR=0.0.0.0:2089
OTONO_DB_DSN=${DB_USER}:${DB_PASS}@tcp(127.0.0.1:3306)/${DB_NAME}?parseTime=true&charset=utf8mb4&collation=utf8mb4_unicode_ci&loc=UTC
OTONO_PUBLIC_URL=${PUBLIC_URL}
OTONO_TLS=1
OTONO_ADMIN_EMAIL=${ADMIN_EMAIL}
OTONO_COMPANY=Otono Hosting
OTONO_GEOIP_DB=/var/lib/otono/geoip/dbip-country-lite.mmdb
OTONO_PANEL_ONLY=${PANEL_ONLY}
OTONO_ACCOUNT_SERVERS=${ACCOUNT_SERVERS}
OTONO_DNS_SERVERS=${DNS_SERVERS}
OTONO_DNS_OPEN=$([[ $DNS_CHOSEN -eq 1 && -z "$DNS_SERVERS" ]] && echo 1 || echo 0)
OTONO_SETUP=$([[ $WIZARD -eq 1 ]] && echo wizard || echo done)
EOF
    )
  else
    log "going on with the settings in $ENV_FILE; change them there"
    cp -p "$ENV_FILE" "${ENV_FILE}.new"
    sed -i -e '/^OTONO_ADMIN_PASSWORD=/d' -e '$a\' "${ENV_FILE}.new" # and a newline at the end
  fi
  printf 'OTONO_ADMIN_PASSWORD=%s\n' "$ADMIN_PASS" >> "${ENV_FILE}.new"
  chown root:otono "${ENV_FILE}.new"
  chmod 0640 "${ENV_FILE}.new"
  mv -f "${ENV_FILE}.new" "$ENV_FILE"
  rm -f "$CHOICE_FILE"

  log "creating database"
  mysql -uroot <<SQL
CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
ALTER USER '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'localhost';
FLUSH PRIVILEGES;
SQL
fi

open_admin_ports() {
  if [[ -n "${OTONO_ADMIN_ALLOW:-}" ]]; then
    for src in ${OTONO_ADMIN_ALLOW}; do
      family=ipv4
      [[ "$src" == *:* ]] && family=ipv6
      for port in 2087 2089; do
        fw --add-rich-rule="rule family=${family} source address=${src} port port=${port} protocol=tcp accept"
      done
    done
    # The other servers fetch their installation from the panel.
    for src in ${DNS_SERVERS//,/ } ${ACCOUNT_SERVERS//,/ }; do
      family=ipv4
      [[ "$src" == *:* ]] && family=ipv6
      fw --add-rich-rule="rule family=${family} source address=${src} port port=2087 protocol=tcp accept"
    done
    # An earlier run without OTONO_ADMIN_ALLOW opened them to everyone.
    for port in 2087 2089; do
      fw --remove-port=${port}/tcp 2>/dev/null || true
      ! fw --query-port=${port}/tcp 2>/dev/null || log "warning: port ${port} is still open to every address: close it on the Firewall page"
    done
  elif fw --list-rich-rules | grep -q 'port port="2087".* accept'; then
    log "2087/2089 stay limited to the addresses that are allowed now"
  else
    fw --add-port=2087/tcp
    fw --add-port=2089/tcp
    log "warning: 2087/2089 are open to every address; set OTONO_ADMIN_ALLOW or add Host Access rules"
  fi
}
if [[ $INSTALLED -eq 0 ]]; then
  log "firewall"
  # Before the services: what they open is closed until its rule is there.
  open_ssh_ports
  # The account panel (2083) is for customers anywhere. The administrator panel (2087) and the
  # LiteSpeed WebAdmin gate (2089) are opened only to OTONO_ADMIN_ALLOW when it is set.
  if [[ $DNS_ONLY -eq 0 ]]; then
    fw --add-service=http
    fw --add-service=https
    fw --add-port=443/udp # HTTP/3, which OpenLiteSpeed offers to browsers
  fi
  # The panels are on the panel's server; a node's agent port is opened by join.sh, to the
  # panel's address only.
  if [[ "$NODE" != 1 ]]; then
    fw --add-port=2083/tcp
    open_admin_ports
  fi
  if [[ $DNS_ONLY -eq 0 && $PANEL_ONLY -eq 0 ]]; then # port 53 of a DNS server is opened by the panel, once it has zones
    # Nobody opens these by hand: mail and FTP of the accounts must work (the same list as
    # hostingPorts, cmd/otono-agent/server_hosting.go). Only the
    # encrypted mailbox ports (993, 995); FTP takes TLS only. Postfix answers other machines
    # from the first mail domain on. 30000-30100: PassivePortRange (cmd/otono-agent/ftp.go).
    for port in 25 465 587 993 995 21 30000-30100; do fw --add-port="${port}/tcp"; done
  fi

  log "initializing services"
  systemctl enable --now firewalld "${BASE_SERVICES[@]}" "${HOSTING_SERVICES[@]}"
elif [[ -n "${OTONO_ADMIN_ALLOW:-}" ]]; then
  if [[ $FW_RUNNING -eq 1 ]]; then open_admin_ports; else log "warning: firewalld does not run; OTONO_ADMIN_ALLOW was not applied"; fi
fi

# Started from /opt/otono-v3 itself there is nothing to copy (cp would fail).
if [[ ! "$ROOT" -ef /opt/otono-v3 ]]; then
  # Not over the old source: a Go file that moved would be there twice and not build.
  for dir in cmd internal; do [[ ! -d "${ROOT}/${dir}" ]] || rm -rf "/opt/otono-v3/${dir}"; done
  cp -a "${ROOT}/." /opt/otono-v3/
fi
# Root's: root runs the scripts in deploy/, so the panel's own user must not be able to change
# them. otonod writes only to these three folders; on an update it runs while this does, so they
# are left out here.
own=(find /opt/otono-v3 "(" -path /opt/otono-v3/state -o -path /opt/otono-v3/panel-tls -o -path /opt/otono-v3/lsadmin-gate ")" -prune -o)
"${own[@]}" -exec chown -h root:otono {} +
"${own[@]}" ! -type l -exec chmod g-w,o-w {} +
chmod 0750 /opt/otono-v3
if [[ "$NODE" != 1 ]]; then
  for dir in state panel-tls lsadmin-gate; do
    install -d -o otono -g otono -m 0700 "/opt/otono-v3/${dir}"
    chown -R -h otono:otono "/opt/otono-v3/${dir}"
  done
fi
if [[ "$NODE" == 1 ]]; then
  # From the panel, over the pinned connection join.sh made: the same version as the panel.
  STAGE=$(mktemp -d /root/otono-install.XXXXXX)
  cp "${ROOT}/bin/"otono-* "$STAGE/"
elif [[ $USE_RELEASE -eq 0 ]]; then
  log "building from source"
  cd /opt/otono-v3
  export GOTOOLCHAIN=auto
  # Built by user otono in a new folder only it can enter (see the release branch above).
  STAGE=$(sudo -u otono mktemp -d /tmp/otono-build.XXXXXX)
  for bin in otonod otono-agent otono-mailfilter; do
    sudo -u otono env GOTOOLCHAIN=auto GOCACHE="${STAGE}/gocache" GOMODCACHE="${STAGE}/gomod" go build -o "${STAGE}/${bin}" "./cmd/${bin}"
  done
fi
BINS=()
PROGRAMS=(otonod otono-agent otono-mailfilter)
SERVICES=(otonod otono-agent)
[[ "$NODE" != 1 ]] || { PROGRAMS=(otono-agent otono-mailfilter); SERVICES=(otono-agent); }
for bin in "${PROGRAMS[@]}"; do
  [[ ! -f "${STAGE}/${bin}" ]] || BINS+=("$bin") # otono-mailfilter is optional in a bundle
done

# `otono api ...`: the command line is otonod itself (cmd/otonod/cli.go).
[[ "$NODE" == 1 ]] || ln -sfn /usr/local/bin/otonod /usr/local/bin/otono

# Again on an update when one of the two certificates (825 days) ends within 90 days, or does not
# belong to its key (a renewal that stopped half way).
tls_renew() {
  local c
  for c in server client; do
    openssl x509 -checkend 7776000 -noout -in "/etc/otono/agent-tls/$c.crt" >/dev/null 2>&1 || return 0
    [[ "$(openssl x509 -pubkey -noout -in "/etc/otono/agent-tls/$c.crt")" == "$(openssl pkey -pubout -in "/etc/otono/agent-tls/$c.key" 2>/dev/null)" ]] || return 0
  done
  return 1
}
# A node gets its certificate from the panel (join.sh).
if [[ "$NODE" == 1 ]]; then
  :
elif [[ $INSTALLED -eq 0 ]] || tls_renew; then
  log "agent TLS"
  bash "${ROOT}/deploy/agent-tls-init.sh"
fi

[[ ! -e /var/lib/otono/webstack/in-progress ]] || die "a web stack switch was started meanwhile: run this again when it has ended"
for unit in "${SERVICES[@]}"; do
  [[ ! -f "/etc/systemd/system/${unit}.service" ]] || cp -p "/etc/systemd/system/${unit}.service" "${UNITS}/${unit}.old"
  cp "${ROOT}/deploy/${unit}.service" "/etc/systemd/system/${unit}.service"
done
systemctl daemon-reload
if [[ $INSTALLED -eq 1 ]]; then
  # It dumps the database, restarts both services and puts the old binaries back on a failure.
  code=0
  bash "${ROOT}/deploy/deploy.sh" -d "$STAGE" "${BINS[@]}" || code=$?
  # 2: deployed, but SELinux logged new denials (it says so).
  if [[ $code -ne 0 && $code -ne 2 ]]; then
    for unit in otonod otono-agent; do [[ ! -f "${UNITS}/${unit}.old" ]] || cp -p "${UNITS}/${unit}.old" "/etc/systemd/system/${unit}.service"; done
    systemctl daemon-reload
    systemctl restart otono-agent otonod || true # deploy.sh started them with the new units
    die "the new binaries do not run; the old ones are back (see above)"
  fi
else
  for bin in "${BINS[@]}"; do install -m 0755 "${STAGE}/${bin}" "/usr/local/bin/${bin}"; done
  systemctl enable "${SERVICES[@]}"
  # Restart, not start: an earlier run may have left them running with older files.
  systemctl restart "${SERVICES[@]}"
fi

if [[ "$NODE" == 1 ]]; then
  echo node > /etc/otono/role
  log "this server is ready to join its panel"
  exit 0
fi

# The administrator password is needed only to create the first administrator. Once the
# panel answers, it is removed from v3.env so it is not kept on disk (it is printed below).
HEALTH_URL="https://127.0.0.1:$(env_value OTONO_ADDR | sed 's/.*://')/api/health"
[[ "$(env_value OTONO_TLS)" != 0 ]] || HEALTH_URL="${HEALTH_URL/https/http}"
[[ "$HEALTH_URL" != *1:/* ]] || HEALTH_URL="${HEALTH_URL/1:/1:2087}" # no OTONO_ADDR: the default port
for _ in $(seq 1 30); do
  curl -fsk "$HEALTH_URL" >/dev/null 2>&1 && break
  sleep 2
done
curl -fsk "$HEALTH_URL" >/dev/null 2>&1 ||
  die "the panel did not answer (journalctl -u otonod). The administrator's password is OTONO_ADMIN_PASSWORD in $ENV_FILE; delete that line once you can sign in"
[[ $INSTALLED -eq 1 ]] || sed -i '/^OTONO_ADMIN_PASSWORD=/d' "$ENV_FILE"

# --dns=local on a server with accounts: its name server answers everybody (Zone cluster > Open).
if [[ $INSTALLED -eq 0 && $PANEL_ONLY -eq 0 && "$(env_value OTONO_DNS_OPEN)" == 1 ]]; then
  /usr/local/bin/otono api -X POST server/dns-public '{}' >/dev/null ||
    log "warning: port 53 is not open yet: use the DNS page of the panel"
fi

# phpMyAdmin, webmail and the catch-all hosts come from the agent for every web stack
# (00-otono-stack.conf in /etc/httpd/conf.d, and in /etc/nginx/conf.d with NGINX in front).

echo
if [[ $INSTALLED -eq 1 ]]; then
  echo "Otono Panel v3 is updated: $(env_value OTONO_PUBLIC_URL)"
  echo "Passwords, settings and services are as they were."
  # The run that made the administrator may have stopped before it showed the password.
  [[ -z "$(env_value OTONO_ADMIN_PASSWORD)" ]] ||
    echo "The administrator's first password is still in $ENV_FILE (OTONO_ADMIN_PASSWORD): delete that line once you can sign in."
  exit 0
fi
echo "Otono Panel v3: $(env_value OTONO_PUBLIC_URL)"
echo "Administrator:  admin"
echo "Password:       ${ADMIN_PASS}   (shown once; not stored on the server)"
echo "Certificate:    self-signed; set OTONO_TLS_CERT/OTONO_TLS_KEY in /etc/otono/v3.env for your own"
if [[ "$HEALTH_URL" == https:* ]]; then
  PRINT=$(openssl s_client -connect "$(sed 's#https://##; s#/.*##' <<<"$HEALTH_URL")" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2) || PRINT=""
  if [[ -n "$PRINT" ]]; then
    echo "Fingerprint:    $PRINT"
    echo "                The browser warns once: compare this SHA-256 fingerprint before you go on."
    echo "                On a server installed again the browser may refuse its old name: open the panel by IP address."
  fi
fi
if [[ "${OTONO_INSTALL_PACKAGES:-1}" != 0 ]]; then
  # check-update ends with 100 when there are updates: not a failure (pipefail).
  UPDATES=$({ dnf -q check-update 2>/dev/null || true; } | awk 'NF==3 && $1 ~ /\.(x86_64|noarch)$/' | wc -l) || UPDATES=0
  [[ "$UPDATES" -eq 0 ]] || echo "Updates:        $UPDATES system updates are waiting. Install them (dnf upgrade) and restart before you add a web server or PHP versions."
fi
echo
if [[ $WIZARD -eq 1 && $INSTALLED -eq 0 ]]; then
  echo "Sign in there: the setup wizard asks what this server is for and installs the rest."
  exit 0
fi
echo "Post-install:"
if [[ $PANEL_ONLY -eq 1 && -n "$ACCOUNT_SERVERS" ]]; then
  echo "  Servers for accounts ${ACCOUNT_SERVERS//,/, }: Servers in the panel shows each one with the command to paste into it"
elif [[ $PANEL_ONLY -eq 1 ]]; then
  echo "  This server is for the panel only. Before the first account: Servers > Add server"
fi
if [[ -n "$DNS_SERVERS" ]]; then
  echo "  DNS servers ${DNS_SERVERS//,/, }: Servers in the panel shows each one with the command to paste into it"
fi
echo "  1. configure mail/DNS/FTP modules from the panel"
echo "  2. run deploy/install.sh --check on the node at any time"
echo "  3. keep /etc/otono/backup.key and /etc/otono/agent-tls safe"

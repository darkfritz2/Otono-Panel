#!/usr/bin/env bash
# Put a panel backup (otono-panel-<stamp>.tar, docs/BACKUPS.md) on this server: the panel
# database and /etc/otono. Run as root on a server with the panel installed:
#
#   deploy/panel-restore.sh [--replace] otono-panel-<stamp>.tar
#
# Without --replace it refuses a panel that already has accounts, and a backup without any. When it
# fails, the panel from before is put back. The accounts' files come back afterwards: Backup &
# transfers > Restore from destination, or Restore > Upload backup. The page of that name runs this
# script too (agent panel_restore.go). When the accounts are back and the add-ons the old server had
# are installed (email-suite.sh), run
#
#   deploy/panel-restore.sh --finish otono-panel-<stamp>.tar
#
# It writes the server-wide mail, FTP and hostname settings to the server, and puts back
# calendars, contacts and webmail's address books. Until then scheduled backups are held: their
# clean-up would remove the copies the server is rebuilt from.
set -euo pipefail
umask 077

die() { echo "error: $*" >&2; exit 1; }
REPLACE=0 FINISH=0
case "${1:-}" in --replace) REPLACE=1; shift ;; --finish) FINISH=1; shift ;; esac
[ $# -eq 1 ] || { echo "usage: $0 [--replace | --finish] otono-panel-<stamp>.tar" >&2; exit 64; }
[ "$(id -u)" -eq 0 ] || die "run as root"
[ -f "$1" ] || die "no such file: $1"
[ -f /etc/otono/v3.env ] || die "install the panel first (docs/INSTALLATION.md)"

HOLD=/var/lib/otono/backup-hold
WORK=$(mktemp -d /root/otono-panel-restore.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
tar -xf "$1" -C "$WORK" panel.sql config.tar.gz manifest.json
grep -q '"otono-panel-backup"' "$WORK/manifest.json" || die "not a panel backup"
tail -n 1 "$WORK/panel.sql" | grep -q 'Dump completed' || die "panel.sql is cut off"
mkdir "$WORK/new"
tar -xzf "$WORK/config.tar.gz" -C "$WORK/new"

# read_dsn FILE: the database user, password and name in a v3.env.
read_dsn() {
	local dsn rest
	dsn=$(sed -n 's/^OTONO_DB_DSN=//p' "$1" | head -n 1 | sed "s/^[\"']//; s/[\"']\$//")
	DB_USER=${dsn%%:*}
	rest=${dsn#*:}
	DB_PASS=${rest%@tcp(*}
	DB_NAME=${dsn##*)/}
	DB_NAME=${DB_NAME%%\?*}
	[[ "$DB_USER" =~ ^[a-zA-Z0-9_]+$ && "$DB_NAME" =~ ^[a-zA-Z0-9_]+$ ]] || die "cannot read OTONO_DB_DSN in $1"
	[ -n "$DB_PASS" ] && [ "$DB_PASS" != "$rest" ] || die "cannot read the database password in $1"
	case "$DB_PASS" in *\'* | *\\*) die "the database password in $1 has a quote or a backslash: set it by hand" ;; esac
}
# health_url: where the panel of the restored settings answers (another port, no TLS).
health_url() {
	local port scheme=https
	port=$(sed -n 's/^OTONO_ADDR=//p' /etc/otono/v3.env | tail -n 1 | tr -d "\"'" | sed 's/.*://')
	[[ "$port" =~ ^[0-9]+$ ]] || port=2087
	! grep -Eq "^OTONO_TLS=[\"']?0" /etc/otono/v3.env || scheme=http
	echo "$scheme://127.0.0.1:$port/api/health"
}
panel_db() { read_dsn /etc/otono/v3.env && echo "$DB_NAME"; }
# set_db_user: the MariaDB user gets the password read_dsn found. On stdin: it must not show in the
# process list.
set_db_user() {
	mysql <<SQL
CREATE USER IF NOT EXISTS '$DB_USER'@'localhost' IDENTIFIED BY '$DB_PASS';
ALTER USER '$DB_USER'@'localhost' IDENTIFIED BY '$DB_PASS';
GRANT ALL PRIVILEGES ON \`$DB_NAME\`.* TO '$DB_USER'@'localhost';
SQL
}

# The panel database is back, but these settings live in Postfix, Pure-FTPd and /etc/hosts: until
# they are written there, the panel shows checks as on that the server does not make.
finish() {
	local bad=0 dav=/var/lib/radicale/collections
	step() { if "${@:2}" >/dev/null; then echo "ok: $1"; else echo "NOT done: $1" >&2; bad=1; fi; }
	put_dav() {
		mkdir -p "$dav" && cp -r "$WORK/new$dav/." "$dav/" && chown -R radicale:radicale "$dav" || return 1
		restorecon -R "$dav" 2>/dev/null
		systemctl restart radicale
	}
	step "hostname $(hostname)" otono api -X PATCH server/network "{\"action\":\"hostname\",\"hostname\":\"$(hostname)\"}"
	step "FTP settings" otono api -X PATCH ftp/settings "$(otono api ftp/settings)"
	# Saving the backup settings installs restic when they ask for it: without it no account
	# backup runs.
	step "backup settings" otono api -X PATCH backups/settings "$(otono api backups/settings)"
	if [ -f /etc/otono/mail/smtp-checks.json ]; then
		step "SMTP checks" otono api -X PUT mail/smtp-checks "$(cat /etc/otono/mail/smtp-checks.json)"
	fi
	if [ -d "$WORK/new$dav" ]; then
		if ! id radicale >/dev/null 2>&1; then
			echo "NOT done: calendars and contacts: run deploy/email-suite.sh, then this again" >&2; bad=1
		elif [ -n "$(find "$dav/collection-root" -type f -print -quit 2>/dev/null)" ]; then
			echo "left alone: calendars and contacts (this server has some)"
		else
			step "calendars and contacts" put_dav
		fi
	fi
	if [ -f "$WORK/new/webmail.sql" ]; then
		if ! have=$(mysql -N -B -e "SELECT COUNT(*) FROM roundcube.users" 2>/dev/null); then
			echo "NOT done: webmail: run deploy/email-suite.sh, then this again" >&2; bad=1
		elif [ "$have" -ne 0 ]; then
			echo "left alone: webmail's address books (people have signed in here already)"
		else
			step "webmail's address books" mysql roundcube <"$WORK/new/webmail.sql"
		fi
	fi
	# Whatever else is not done: backups must not stay off because webmail is not wanted here.
	if [ -f "$HOLD" ]; then
		release() {
			local on sys
			read -r on sys <"$HOLD" && [[ "$on$sys" =~ ^[01][01]$ ]] || return 1
			mysql "$(panel_db)" -e "UPDATE backup_settings SET enabled=$on, system_files=$sys WHERE id=1" && rm -f "$HOLD" || return 1
			[ "$on" = 1 ] || echo "note: scheduled backups are off, as they were in the panel backup" >&2
		}
		step "scheduled backups as they were" release
	fi
	# At its start the agent gives each mail domain its certificate, otherwise only every hour.
	step "mail certificates" systemctl restart otono-agent
	for _ in $(seq 30); do [ -S /run/otono/agent.sock ] && break; sleep 1; done
	return $bad
}
if [ "$FINISH" -eq 1 ]; then
	finish || die "some steps were not done (above); run this again after solving them"
	exit 0
fi

# The restored settings hold the old server's database password; this server's MariaDB user
# has another one, and the panel would start in recovery mode.
read_dsn /etc/otono/v3.env # it must be readable for the way back
read_dsn "$WORK/new/etc/otono/v3.env"

if [ "$REPLACE" -eq 0 ]; then
	have=$(mysql -N -B -e "SELECT COUNT(*) FROM \`$DB_NAME\`.accounts") || die "cannot read the panel database; --replace overwrites it unread"
	[ "$have" -eq 0 ] || die "this panel has $have account(s); --replace overwrites it"
	# A new server that uploaded its own, still empty panel has the newest copy at the destination.
	grep -q '^INSERT INTO `accounts` ' "$WORK/panel.sql" || die "this panel backup has no accounts: it is probably of a new, empty panel. Choose an older one"
fi

# The sites in the backup are written for the old server's web stack, and a stack switch
# renders every site: it has to come first, on the empty panel.
stack_of() { tr -d '[:space:]' <"$1/etc/otono/web-stack" 2>/dev/null || echo apache; }
OLD_STACK=$(stack_of "$WORK/new")
[ "$(stack_of "")" = "$OLD_STACK" ] || die "the old server ran the web stack $OLD_STACK, this one $(stack_of ""): switch this one first (Server configuration > Web server), then run this again"

# Accounts of a panel that also hosts cannot come back on a server without mail, DNS and FTP.
only() { grep -qs '^OTONO_PANEL_ONLY=1' "$1/etc/otono/v3.env"; }
! only "" || only "$WORK/new" || die "this server was installed for the panel only, the old one with all services: choose Everything on this server in the setup wizard (install.sh --all on a new system), or Servers > Host accounts here too, then run this again"

KEEP=/root/otono-panel-before-$(date -u +%Y%m%dT%H%M%SZ)
mkdir "$KEEP"
cp -a /etc/otono "$KEEP/"
[ ! -f "$HOLD" ] || cp "$HOLD" "$KEEP/backup-hold"
mysqldump --single-transaction --routines --events --add-drop-database --databases "$DB_NAME" >"$KEEP/panel.sql" || die "could not save the panel database that is here now; nothing was changed"
# The destinations known here, with the login this server reaches them by: the accounts' archives are
# fetched from there next, and the restored database may only know the old server's SSH key.
mysql --default-character-set=utf8mb4 -N -B -r "$DB_NAME" -e "SELECT CONCAT('INSERT INTO backup_destinations(name,type,config,secret,enabled) SELECT ',QUOTE(CONCAT(LEFT(name,100),' (added here)')),',',QUOTE(type),',',QUOTE(config),',',QUOTE(secret),',0 FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM backup_destinations WHERE type=',QUOTE(type),' AND config=',QUOTE(config),' AND secret=',QUOTE(secret),');') FROM backup_destinations" >"$WORK/destinations.sql" || die "could not read the backup destinations that are here now; nothing was changed"
# undo puts the panel from before back: whoever started this from the panel's page has no other way in.
undo() {
	set +e
	trap - EXIT
	echo "failed: putting back the panel from before" >&2
	systemctl stop otonod
	if mysql <"$KEEP/panel.sql" && cp -a "$KEEP/otono/." /etc/otono/ && read_dsn /etc/otono/v3.env && set_db_user; then
		if [ -f "$KEEP/backup-hold" ]; then cp "$KEEP/backup-hold" "$HOLD"; else rm -f "$HOLD"; fi
		restorecon -R /etc/otono 2>/dev/null
		systemctl restart otono-agent
		systemctl start otonod
		rm -rf "$WORK"
		echo "NOT restored: the panel from before runs again (a copy of it is in $KEEP)" >&2
	else
		echo "stopped half way: the settings and database from before are in $KEEP, the backup in $WORK" >&2
	fi
	exit 1
}
trap undo EXIT
systemctl stop otonod
mysql <"$WORK/panel.sql"
# Jobs of the moment the copy was made (a termination, a transfer) must not run now.
mysql "$DB_NAME" -e "UPDATE jobs SET status='failed', error='cancelled: the panel was restored from a backup' WHERE status IN ('queued','running')"
mysql --default-character-set=utf8mb4 "$DB_NAME" <"$WORK/destinations.sql"
# Scheduled backups wait for --finish: each new copy counts, and the oldest ones are removed.
mysql -N -B "$DB_NAME" -e "SELECT enabled,system_files FROM backup_settings WHERE id=1" | tr '\t' ' ' >"$HOLD"
mysql "$DB_NAME" -e "UPDATE backup_settings SET enabled=0, system_files=0 WHERE id=1"
set_db_user
cp -a "$WORK/new/etc/otono/." /etc/otono/
if [ -d "$WORK/new/etc/opendkim/keys" ]; then
	mkdir -p /etc/opendkim/keys
	cp -a "$WORK/new/etc/opendkim/keys/." /etc/opendkim/keys/
	! id opendkim >/dev/null 2>&1 || chown -R opendkim:opendkim /etc/opendkim/keys
fi
# Without certbot's files nothing renews the hostname certificate that came back.
if [ -d "$WORK/new/etc/letsencrypt/live" ] && [ ! -d /etc/letsencrypt/live ]; then
	mkdir -p /etc/letsencrypt
	cp -a "$WORK/new/etc/letsencrypt/." /etc/letsencrypt/
fi
# The destinations added on this server are sealed with the key it had until now.
if [ -f "$KEEP/otono/totp.key" ] && ! otono reseal-destinations "$KEEP/otono/totp.key"; then
	echo "note: the login of a backup destination could not be taken over (above): add that destination again" >&2
fi
# The SELinux module it stands for is not in the backup: the slow log sets itself up again.
rm -f /etc/otono/php-trace/slowlog.ready
restorecon -R /etc/otono /etc/opendkim /etc/letsencrypt 2>/dev/null || true
systemctl restart otono-agent
systemctl start otonod
URL=$(health_url)
for _ in $(seq 90); do # a backup of an older panel gets its database changes first
	if curl -fsk "$URL" 2>/dev/null | grep -q '"status":"ok"'; then
		echo "The panel runs with the restored data. Sign in with the old server's password."
		echo "What was here before is in $KEEP: delete it when all is well (it holds passwords)."
		echo "Scheduled backups are held until the last step."
		trap 'rm -rf "$WORK"' EXIT
		echo "Next: restore the accounts, then the last step (Restore from destination, or $0 --finish $1)"
		exit 0
	fi
	sleep 2
done
die "the panel does not answer (journalctl -u otonod)"

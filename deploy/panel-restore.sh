#!/usr/bin/env bash
# Put a panel backup (otono-panel-<stamp>.tar, docs/BACKUPS.md) on this server: the panel
# database and /etc/otono. Run as root on a server with the panel installed:
#
#   deploy/panel-restore.sh [--replace] otono-panel-<stamp>.tar
#
# Without --replace it refuses a panel that already has accounts. The accounts' files come
# back afterwards, one by one: Backups > Restore > Upload backup.
set -euo pipefail
umask 077

die() { echo "error: $*" >&2; exit 1; }
REPLACE=0
[ "${1:-}" = "--replace" ] && { REPLACE=1; shift; }
[ $# -eq 1 ] || { echo "usage: $0 [--replace] otono-panel-<stamp>.tar" >&2; exit 64; }
[ "$(id -u)" -eq 0 ] || die "run as root"
[ -f "$1" ] || die "no such file: $1"
[ -f /etc/otono/v3.env ] || die "install the panel first (docs/INSTALLATION.md)"

WORK=$(mktemp -d /root/otono-panel-restore.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
tar -xf "$1" -C "$WORK" panel.sql config.tar.gz manifest.json
grep -q '"otono-panel-backup"' "$WORK/manifest.json" || die "not a panel backup"
tail -n 1 "$WORK/panel.sql" | grep -q 'Dump completed' || die "panel.sql is cut off"
mkdir "$WORK/new"
tar -xzf "$WORK/config.tar.gz" -C "$WORK/new"

# The restored settings hold the old server's database password; this server's MariaDB user
# has another one, and the panel would start in recovery mode.
DSN=$(sed -n 's/^OTONO_DB_DSN=//p' "$WORK/new/etc/otono/v3.env" | head -n 1 | sed "s/^[\"']//; s/[\"']\$//")
DB_USER=${DSN%%:*}
REST=${DSN#*:}
DB_PASS=${REST%@tcp(*}
DB_NAME=${DSN##*)/}
DB_NAME=${DB_NAME%%\?*}
[[ "$DB_USER" =~ ^[a-zA-Z0-9_]+$ && "$DB_NAME" =~ ^[a-zA-Z0-9_]+$ ]] || die "cannot read OTONO_DB_DSN in the backup"
[ -n "$DB_PASS" ] && [ "$DB_PASS" != "$REST" ] || die "cannot read the database password in the backup"
case "$DB_PASS" in *\'* | *\\*) die "the database password has a quote or a backslash: set it by hand" ;; esac

if [ "$REPLACE" -eq 0 ]; then
	have=$(mysql -N -B -e "SELECT COUNT(*) FROM \`$DB_NAME\`.accounts") || die "cannot read the panel database; --replace overwrites it unread"
	[ "$have" -eq 0 ] || die "this panel has $have account(s); --replace overwrites it"
fi

# The sites in the backup are written for the old server's web stack, and a stack switch
# renders every site: it has to come first, on the empty panel.
stack_of() { tr -d '[:space:]' <"$1/etc/otono/web-stack" 2>/dev/null || echo apache; }
OLD_STACK=$(stack_of "$WORK/new")
[ "$(stack_of "")" = "$OLD_STACK" ] || die "the old server ran the web stack $OLD_STACK, this one $(stack_of ""): switch this one first (Server configuration > Web server), then run this again"

KEEP=/root/otono-panel-before-$(date -u +%Y%m%dT%H%M%SZ)
mkdir "$KEEP"
cp -a /etc/otono "$KEEP/"
mysqldump --single-transaction --routines --events --add-drop-database --databases "$DB_NAME" >"$KEEP/panel.sql" || die "could not save the panel database that is here now; nothing was changed"
# From here the work folder stays unless all goes well.
trap 'echo "stopped half way: the settings and database from before are in $KEEP, the backup in $WORK" >&2' EXIT
systemctl stop otonod
mysql <"$WORK/panel.sql"
# Jobs of the moment the copy was made (a termination, a transfer) must not run now.
mysql "$DB_NAME" -e "UPDATE jobs SET status='failed', error='cancelled: the panel was restored from a backup' WHERE status IN ('queued','running')"
# On stdin: the password must not show in the process list.
mysql <<SQL
CREATE USER IF NOT EXISTS '$DB_USER'@'localhost' IDENTIFIED BY '$DB_PASS';
ALTER USER '$DB_USER'@'localhost' IDENTIFIED BY '$DB_PASS';
GRANT ALL PRIVILEGES ON \`$DB_NAME\`.* TO '$DB_USER'@'localhost';
SQL
cp -a "$WORK/new/etc/otono/." /etc/otono/
if [ -d "$WORK/new/etc/opendkim/keys" ]; then
	mkdir -p /etc/opendkim/keys
	cp -a "$WORK/new/etc/opendkim/keys/." /etc/opendkim/keys/
	! id opendkim >/dev/null 2>&1 || chown -R opendkim:opendkim /etc/opendkim/keys
fi
restorecon -R /etc/otono /etc/opendkim 2>/dev/null || true
systemctl restart otono-agent
systemctl start otonod
for _ in $(seq 30); do
	if curl -fsk https://127.0.0.1:2087/api/health 2>/dev/null | grep -q '"status":"ok"'; then
		echo "The panel runs with the restored data. Sign in with the old server's password."
		echo "What was here before is in $KEEP: delete it when all is well (it holds passwords)."
		trap 'rm -rf "$WORK"' EXIT
		echo "Next: Backups > Restore > Upload backup for each account."
		exit 0
	fi
	sleep 2
done
die "the panel does not answer (journalctl -u otonod)"

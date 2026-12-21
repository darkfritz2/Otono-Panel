#!/usr/bin/env bash
# Deploy prebuilt Otono binaries on this server, backing up the running ones first.
# Run as root on the server:
#
#   deploy/deploy.sh [-d BUILD_DIR] otonod otono-agent otono-mailfilter
#
# BUILD_DIR (default /root/build) holds the new binaries, built for linux/amd64.
# For each name it:
#   1. counts today's SELinux denials;
#   2. copies the running binary to /root/otono-bin-backup-<timestamp>/;
#   3. installs the new one in /usr/local/bin (mode 0755);
#   4. restarts its service (otono-agent before otonod; the mail filter is started by
#      Postfix per message, so nothing restarts for it);
#   5. checks the services and the API health.
# Any failure after step 2 (an install, a restart, a check, a lost ssh session) puts every
# backed-up binary back and restarts the services, then exits 1. A database change (migration)
# the new otonod made is not undone: the script names it and the dump to go back to.
# Exit 2: deployed and healthy, but SELinux logged new denials; look at them before going on.
set -euo pipefail

BUILD_DIR=/root/build
BIN_DIR=/usr/local/bin
# The panel's own port and scheme, as in its settings (the defaults: 2087, HTTPS).
panel_env() { sed -n "s/^$1=//p" /etc/otono/v3.env 2>/dev/null | head -n 1 | tr -d "\"'"; }
port=$(panel_env OTONO_ADDR) port=${port##*:}
scheme=https
[ "$(panel_env OTONO_TLS)" != 0 ] || scheme=http
HEALTH_URL=$scheme://127.0.0.1:${port:-2087}/api/health

usage() {
	echo "usage: $0 [-d BUILD_DIR] {otonod|otono-agent|otono-mailfilter}..." >&2
	exit 64
}

while getopts "d:h" opt; do
	case "$opt" in
	d) BUILD_DIR=$OPTARG ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))
[ $# -gt 0 ] || usage
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

# Only the panel's own binaries; each name once.
declare -A seen=()
names=()
for name in "$@"; do
	case "$name" in
	otonod | otono-agent | otono-mailfilter) ;;
	*) echo "unknown binary: $name" >&2; usage ;;
	esac
	[ -n "${seen[$name]:-}" ] && continue
	seen[$name]=1
	names+=("$name")
	new="$BUILD_DIR/$name"
	[ -f "$new" ] && [ ! -L "$new" ] || { echo "missing: $new" >&2; exit 1; }
	head -c 4 "$new" | grep -q $'\x7fELF' || { echo "not an executable: $new" >&2; exit 1; }
done

# --input-logs and </dev/null: without a terminal, ausearch reads stdin instead of the log.
denials() { ausearch --input-logs -m avc -ts today </dev/null 2>/dev/null | grep -c denied || true; }

# Restart order: the agent first, so otonod's start-up calls reach the new agent.
services() {
	for s in otono-agent otonod; do
		for name in "${names[@]}"; do
			[ "$name" = "$s" ] && echo "$s"
		done
	done
	return 0
}

# A service that exits at once still shows "active" for a moment and is restarted by
# systemd: it must keep the same main process for 5 seconds.
healthy() {
	local s pid
	declare -A pids=()
	sleep 2
	for s in $(services); do
		pids[$s]=$(systemctl show -p MainPID --value "$s")
	done
	sleep 5
	for s in $(services); do
		pid=$(systemctl show -p MainPID --value "$s")
		if ! systemctl is-active --quiet "$s" || [ "$pid" = 0 ] || [ "$pid" != "${pids[$s]}" ]; then
			echo "$s is not running steadily" >&2
			return 1
		fi
	done
	for _ in $(seq 1 15); do
		curl -fsk --max-time 5 "$HEALTH_URL" | grep -q '"status":"ok"' && return 0
		sleep 2
	done
	echo "health check failed: $HEALTH_URL" >&2
	return 1
}

# An agent built before 2026-12-18 does not know the sockets systemd holds for it: Postfix
# would wait on them. Run before each restart, so a rollback is covered too.
drop_policy_socket() {
	local dropin=/etc/systemd/system/otono-agent.service.d/mail-policy.conf
	[ -f "$dropin" ] || return 0
	grep -q 'otono-agent-mail.socket' "$BIN_DIR/otono-agent" && return 0
	systemctl disable --now otono-agent-mail.socket || true
	rm -f "$dropin" /etc/systemd/system/otono-agent-mail.socket
	systemctl daemon-reload
}

# The panel's database, as its settings name it.
db=$(sed -n 's#^OTONO_DB_DSN=.*@tcp([^)]*)/\([A-Za-z0-9_]*\).*#\1#p' /etc/otono/v3.env 2>/dev/null | head -n 1)
db=${db:-otono_v3}
migrations() { mysql -N "$db" -e 'SELECT COUNT(*) FROM schema_migrations' 2>/dev/null || true; }

before=$(denials)
migrated_before=$(migrations)
backup="/root/otono-bin-backup-$(date +%Y%m%d%H%M%S)"
mkdir -m 0700 "$backup"
for name in "${names[@]}"; do
	if [ -f "$BIN_DIR/$name" ]; then cp -a "$BIN_DIR/$name" "$backup/"; fi
done
# The 2FA secrets and the logins of the backup destinations as they are now: a new otonod encrypts
# plain ones at start, which an older binary cannot read. A rollback puts them back (run it by hand
# too when you go back to a build older than that encryption later, once no job waits:
# mysql otono_v3 < <backup>/secrets.sql). Only the secrets, so nothing else that changed since is lost.
secrets_sql() {
	local table key
	for table in user_totp:user_id backup_destinations:id; do
		key=${table#*:} table=${table%:*}
		mysql -N -r "$db" -e "SELECT CONCAT('UPDATE $table SET secret=CONVERT(X\'',HEX(secret),'\' USING utf8mb4) WHERE $key=',$key,';') FROM $table" || return 1
	done
}
if [ -n "${seen[otonod]:-}" ] && [ -n "$migrated_before" ]; then
	secrets_sql >"$backup/secrets.sql" ||
		{ echo "the copy of the stored secrets failed; nothing was changed" >&2; exit 1; }
fi
# The whole database, for a new otonod that migrates it. Without it there is no way back: stop.
if [ -n "${seen[otonod]:-}" ] && [ -n "$migrated_before" ]; then
	mysqldump --single-transaction "$db" | gzip >"$backup/otono_v3.sql.gz" ||
		{ echo "the database dump failed; nothing was changed" >&2; exit 1; }
fi
echo "backup: $backup"

# Through a temporary name: a full disk must not leave half a program in place.
put() { install -m 0755 "$1" "$2.new" && mv -f "$2.new" "$2"; }

rollback() {
	trap - EXIT
	trap '' HUP INT TERM # a second Ctrl-C must not stop this half way
	set +e
	echo "rolling back from $backup" >&2
	for name in "${names[@]}"; do
		rm -f "$BIN_DIR/$name.new"
		if [ -f "$backup/$name" ]; then
			put "$backup/$name" "$BIN_DIR/$name" || echo "$name not put back: copy it from $backup by hand" >&2
		else
			rm -f "$BIN_DIR/$name" # there was none before
		fi
	done
	drop_policy_socket || true
	if [ -s "$backup/secrets.sql" ]; then
		systemctl stop otonod || true # the new one would encrypt them again
		mysql "$db" <"$backup/secrets.sql" || echo "secrets.sql not restored: run it by hand" >&2
	fi
	for s in $(services); do
		systemctl restart "$s" || true
	done
	if healthy; then echo "rolled back; the old binaries run" >&2; else echo "rolled back, but still unhealthy" >&2; fi
	local now
	now=$(migrations)
	if [ "$now" != "$migrated_before" ]; then
		echo "the new otonod changed the database (migrations: $migrated_before before, ${now:-unknown} now)." >&2
		echo "Only if the old one does not work with it, and losing what changed since is fine:" >&2
		echo "  systemctl stop otonod && zcat $backup/otono_v3.sql.gz | mysql $db && systemctl start otonod" >&2
	fi
	exit 1
}

# From here every way out but the one at the end goes through the rollback.
trap rollback EXIT
trap 'exit 1' HUP INT TERM
for name in "${names[@]}"; do
	put "$BUILD_DIR/$name" "$BIN_DIR/$name"
done
drop_policy_socket
for s in $(services); do
	systemctl restart "$s"
done
healthy || exit 1
trap - EXIT HUP INT TERM

after=$(denials)
echo "deployed: ${names[*]}"
echo "SELinux denials today: before $before, after $after"
if [ "$after" -gt "$before" ]; then
	echo "new SELinux denials: ausearch --input-logs -m avc -ts today" >&2
	exit 2
fi

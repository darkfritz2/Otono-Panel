#!/usr/bin/env bash
# Tries panel-restore.sh in a scratch folder with a scratch database (zz_prestore) on the real MariaDB
# and stand-ins for the services: it touches no panel. Run as root: bash deploy/panel-restore_test.sh
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
N=zz_prestore
found=$(mysql -N -e "SHOW DATABASES LIKE '$N'; SELECT User FROM mysql.user WHERE User='$N'") || exit 1
[ -z "$found" ] || { echo "$N exists already"; exit 1; }
T=$(mktemp -d /root/panel-restore-test.XXXXXX) || exit 1
trap 'mysql -e "DROP DATABASE IF EXISTS $N; DROP USER IF EXISTS $N@localhost"; rm -rf "${T:?}"' EXIT
mkdir -p "$T"/{stub,etc/otono,var/otono,root,old/etc/otono,pack}
sed -e "s#/etc/#$T/etc/#g" -e "s#/var/lib/#$T/var/#g" -e "s#/root/otono-panel#$T/root/otono-panel#g" \
	-e "s#\"\$WORK/new$T/etc/#\"\$WORK/new/etc/#g" -e "s#\"\$1$T/etc/#\"\$1/etc/#g" -e "s#seq 90#seq 1#" -e "s#stack_of \"\"#stack_of \"$T\"#g" -e "s#only \"\"#only \"$T\"#g" "$HERE/panel-restore.sh" >"$T/run.sh"
if grep -E '(^|[ "=])/(etc|var)/' "$T/run.sh" | grep -v '^#' | grep -q .; then echo "panel-restore.sh changed: this test would touch real files"; exit 1; fi
echo 'echo "$*" >>"'"$T"'/calls"' >"$T/stub/systemctl"
echo '[ "$2" = "http://127.0.0.1:8443/api/health" ] && [ ! -e "'"$T"'/sick" ] && echo "{\"status\":\"ok\"}"' >"$T/stub/curl"
echo 'echo "otono $*" >>"'"$T"'/calls"' >"$T/stub/otono"
for f in sleep restorecon; do echo ':' >"$T/stub/$f"; done
for f in "$T"/stub/*; do sed -i '1i #!/usr/bin/env bash' "$f"; done
chmod 755 "$T"/stub/*

db() { mysql -N -B "$N" -e "$1"; }
tables() {
	mysql -e "DROP DATABASE IF EXISTS $N; CREATE DATABASE $N CHARACTER SET utf8mb4"
	db "CREATE TABLE accounts(id INT); CREATE TABLE jobs(id INT, status VARCHAR(20), error TEXT); CREATE TABLE backup_settings(id INT, enabled INT, system_files INT); INSERT INTO backup_settings VALUES (1,1,1);
		CREATE TABLE backup_destinations(id BIGINT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(120), type VARCHAR(20), config LONGTEXT, secret LONGTEXT, enabled INT)"
}
dsn() { echo "OTONO_DB_DSN=$N:$1@tcp(127.0.0.1:3306)/$N?parseTime=true"; }
# pack FILE: the database as it is now, as the old server's panel backup.
pack() {
	mysqldump --add-drop-database --databases "$N" >"$T/pack/panel.sql"
	tar -czf "$T/pack/config.tar.gz" -C "$T/old" etc
	echo '{"format": "otono-panel-backup"}' >"$T/pack/manifest.json"
	tar -cf "$1" -C "$T/pack" panel.sql config.tar.gz manifest.json
}
failed=0
check() { if [ "$2" = "$3" ]; then echo "ok: $1"; else echo "FAILED: $1: got '$2', want '$3'"; failed=1; fi; }
run() { env PATH="$T/stub:$PATH" bash "$T/run.sh" "$@" >"$T/out" 2>&1; }

{ dsn oldpass1; echo "OTONO_ADDR=0.0.0.0:8443"; echo "OTONO_TLS=0"; } >"$T/old/etc/otono/v3.env" # the old panel had a port of its own
tables
pack "$T/empty.tar"
db "INSERT INTO accounts VALUES (7); INSERT INTO jobs VALUES (1,'queued',NULL),(2,'completed',NULL); INSERT INTO backup_destinations(name,type,config,secret,enabled) VALUES ('old','rsync','{\"host\":\"a\"}','{}',1)"
pack "$T/full.tar"
SECRET='{"privateKey":"line1\\nit'"''"'s"}' # a backslash and a quote must survive
fresh() {
	tables
	db "INSERT INTO backup_destinations(name,type,config,secret,enabled) VALUES ('Zürich','rsync','{\"host\":\"b\"}','$(printf %s "$SECRET" | sed 's/\\/\\\\/g')',0),('same','rsync','{\"host\":\"a\"}','{}',0)"
	dsn newpass1 >"$T/etc/otono/v3.env"
	rm -f "${T:?}/sick" "${T:?}/var/otono/backup-hold"
	rm -rf "${T:?}/root" && mkdir "$T/root" # runs in one second share the name of their safety copy
}

fresh
run "$T/empty.tar"; check "a backup without accounts is refused" "$? $(db 'SELECT COUNT(*) FROM backup_destinations')" "1 2"

touch "$T/sick"
run "$T/full.tar"; check "a panel that does not answer is undone" "$?" 1
check "the panel from before is back" "$(db 'SELECT (SELECT COUNT(*) FROM accounts),(SELECT COUNT(*) FROM backup_destinations),(SELECT enabled FROM backup_settings)' | tr '\t' ' ') $(grep -c newpass1 "$T/etc/otono/v3.env") $([ -e "$T/var/otono/backup-hold" ] && echo held)" "0 2 1 1 "
check "with its database password" "$(mysql -u"$N" -pnewpass1 -N -e 'SELECT 1' 2>/dev/null)" 1

fresh
want=$(db "SELECT MD5(CONCAT(name,' (added here)',config,secret)) FROM backup_destinations WHERE id=1")
echo key-of-the-new-server >"$T/etc/otono/totp.key"
run "$T/full.tar"; check "the restore" "$?" 0
key=$(sed -n 's/^otono reseal-destinations //p' "$T/calls")
check "the new server's destinations are sealed again with its own key" "$(cat "$key")" "key-of-the-new-server"
check "accounts, cancelled jobs, held backups" "$(db "SELECT (SELECT id FROM accounts),(SELECT GROUP_CONCAT(status ORDER BY id) FROM jobs),(SELECT CONCAT(enabled,system_files) FROM backup_settings)" | tr '\t' ' ') $(cat "$T/var/otono/backup-hold")" "7 failed,completed 00 1 1"
check "the new server's destination came along, off, once" "$(db "SELECT COUNT(*),SUM(enabled),SUM(MD5(CONCAT(name,config,secret))='$want') FROM backup_destinations" | tr '\t' ' ')" "2 1 1"
check "the old server's database password" "$(mysql -u"$N" -poldpass1 -N -e 'SELECT 1' 2>/dev/null)" 1

run "$T/full.tar"; check "a panel with accounts is refused" "$?" 1
touch "$T/sick"; mv "$T/root" "$T/root1"; mkdir "$T/root"
run --replace "$T/full.tar"; check "a failed second restore keeps the hold" "$? $(cat "$T/var/otono/backup-hold")" "1 1 1"
rm -f "${T:?}/sick"
run --finish "$T/full.tar"
check "the last step turns backups on again" "$(db 'SELECT CONCAT(enabled,system_files) FROM backup_settings') $([ -e "$T/var/otono/backup-hold" ] && echo held)" "11 "
[ "$failed" -eq 0 ] || cat "$T/out"
exit "$failed"

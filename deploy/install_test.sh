#!/usr/bin/env bash
# Runs install.sh and email-suite.sh, first time and again, in a throwaway copy of this server:
# an overlay over / kept in memory, its own processes and network, and a MariaDB of its own. Nothing
# reaches the real system. systemctl, dnf, semanage and the two services are stand-ins;
# firewall-offline-cmd, MariaDB, openssl and the file system are real.
# Needs root on a server where the panel's packages are installed, and about 400 MB of free memory.
# Run: bash deploy/install_test.sh
set -uo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
if [ "${1:-}" != inside ]; then
	[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
	exec env -i PATH="$PATH" HOME=/root TERM=dumb unshare --mount --net --pid --ipc --uts --fork --kill-child --propagation private bash "$HERE/deploy/install_test.sh" inside
fi

# --- the copy ---
if [ ! -e /otono-install-test ]; then
	set -e
	M=/mnt
	mount -t tmpfs -o size=700m tmpfs $M
	mkdir $M/up $M/work $M/root
	mount -t overlay overlay -o lowerdir=/,upperdir=$M/up,workdir=$M/work $M/root
	touch $M/root/otono-install-test
	mount -t proc proc $M/root/proc
	mount -t tmpfs tmpfs $M/root/dev
	for d in null zero random urandom; do touch $M/root/dev/$d; mount --bind /dev/$d $M/root/dev/$d; done
	ln -s /proc/self/fd $M/root/dev/fd
	# New, empty ones: no socket of the real MariaDB, systemd or agent can be reached.
	for d in run tmp var/lib/mysql; do mount -t tmpfs -o mode=1777 tmpfs $M/root/$d; done
	mkdir -p $M/root/src
	cp -r "$HERE/deploy" $M/root/src/
	ip link set lo up
	exec chroot $M/root bash /src/deploy/install_test.sh inside
fi

cd /
failed=0
ok() { if "${@:2}" >/dev/null 2>&1; then echo "ok   $1"; else echo "FAIL $1"; failed=1; fi; }
no() { ! "$@"; }
# A server without the panel.
rm -rf /etc/otono /opt/otono-v3 /usr/local/bin/otono* /var/lib/otono /var/backups/otono /etc/roundcubemail/config.inc.php \
	/etc/firewalld/zones/* /root/otono-*
S=/stub
mkdir -p $S /state
cat >$S/systemctl <<'X'
#!/bin/bash
echo "$*" >>/state/calls
case "$1" in
is-active) for a in "$@"; do [ "$a" = firewalld ] && exec test -e /state/fw; done ;;
enable) case "$*" in *firewalld*) touch /state/fw ;; esac ;;
show) [[ "$*" == *MainPID* ]] && echo 42 ;;
restart) # otonod makes the administrator at its first start
	case "$*" in *otonod*)
		[ -e /state/panel-broken ] && exit 0
		p=$(sed -n 's/^OTONO_ADMIN_PASSWORD=//p' /etc/otono/v3.env)
		/usr/bin/mysql otono_v3 -e "CREATE TABLE IF NOT EXISTS users(p VARCHAR(99)); INSERT INTO users SELECT '$p' FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM users)"
		touch /state/up ;;
	esac ;;
esac
exit 0
X
cat >$S/curl <<'X'
#!/bin/bash
[ -e /state/up ] && echo '{"status":"ok"}'
X
# The running firewall: the same files, plus a note of what was asked for.
cat >$S/firewall-cmd <<'X'
#!/bin/bash
echo "$*" >>/state/fwcalls
[ "$1" = --permanent ] || exit 0
shift; exec /usr/bin/firewall-offline-cmd "$@"
X
cat >$S/mysql <<'X'
#!/bin/bash
[ -e /state/mysql-broken ] && { echo "server has gone away" >&2; exit 1; }
exec /usr/bin/mysql "$@"
X
echo 'echo port ${SSHPORT:-2222}; echo listenaddress 0.0.0.0:${SSHPORT:-2222}' >$S/sshd
echo 'echo "$*" >>/state/dnf' >$S/dnf
echo '[[ "$*" == *php-bcmath* ]] && exit 1; exit 0' >$S/rpm
for n in semanage sleep ausearch systemd-tmpfiles ss; do echo : >$S/$n; done
for f in $S/*; do head -c 2 "$f" | grep -q '#!' || sed -i '1i #!/bin/bash' "$f"; done
chmod 755 $S/*
export PATH=$S:$PATH OTONO_RELEASE_DIR=/rel
# A release without its signature check, and webmail without Radicale.
cat >/src/deploy/release-verify.sh <<'X'
for b in otonod otono-agent; do printf '\x7fELF %s\n' "$(cat /state/version)" >"$2/$b"; done
X
echo 'exit 0' >/src/deploy/radicale.sh
echo one >/state/version
install -d -o mysql -g mysql /db /run/mariadb
mariadb-install-db --no-defaults --user=mysql --datadir=/db --auth-root-authentication-method=socket >/dev/null 2>&1
/usr/libexec/mariadbd --no-defaults --user=mysql --datadir=/db --socket=/var/lib/mysql/mysql.sock --innodb-buffer-pool-size=16M --performance-schema=0 --port=3306 --bind-address=127.0.0.1 >/state/db.log 2>&1 &
for _ in $(seq 30); do /usr/bin/mysql -uroot -e 'SELECT 1' >/dev/null 2>&1 && break; /usr/bin/sleep 1; done
[ "$(/usr/bin/mysql -uroot -N -e 'SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name="otono_v3"')" = 0 ] || { echo "not an empty MariaDB: stop"; exit 1; }

run() { out=$(bash /src/deploy/install.sh 2>&1); code=$?; }
val() { sed -n "s/^$1=//p" /etc/otono/v3.env; }
dbpass() { val OTONO_DB_DSN | sed 's/^otono://; s/@tcp.*//'; }
signs_in() { /usr/bin/mysql -h127.0.0.1 -uotono -p"$(dbpass)" otono_v3 -e 'SELECT 1'; }
admin() { /usr/bin/mysql -N otono_v3 -e 'SELECT p FROM users'; }
fwhas() { /usr/bin/firewall-offline-cmd --list-all 2>/dev/null | grep -qE -- "$1"; }
show() { [ $failed = 0 ] || echo "$out" | sed -E 's/(Password: +)[^ ]+/\1***/' | tail -15; }

echo "== a first run that stops half way (the database goes away)"
touch /state/mysql-broken; run; ok "it stops" test $code -ne 0
rm /state/mysql-broken
cat >/src/deploy/agent-tls-init.sh.bad <<<'exit 1'
mv /src/deploy/agent-tls-init.sh /state/tls; cp /src/deploy/agent-tls-init.sh.bad /src/deploy/agent-tls-init.sh
run; ok "it stops at the certificates" test $code -ne 0
ok "no build folder is left" test -z "$(ls -d /root/otono-install.* 2>/dev/null)"
first=$(dbpass) pass=$(val OTONO_ADMIN_PASSWORD)
ok "the passwords are written down" test -n "$first" -a -n "$pass"
ok "v3.env is closed to others" test "$(stat -c '%U:%G %a' /etc/otono/v3.env)" = "root:otono 640"
ok "SSH on 2222 is open before firewalld starts" fwhas 'ports:.* 2222/tcp|ports: 2222/tcp'
echo "OTONO_COMPANY_NOTE=mine" >>/etc/otono/v3.env
mv /state/tls /src/deploy/agent-tls-init.sh
touch /state/panel-broken; run; ok "it stops when the panel does not answer" test $code -ne 0
ok "the password is still written down" test "$(val OTONO_ADMIN_PASSWORD)" = "$pass"
rm /state/panel-broken; printf %s "$(cat /etc/otono/v3.env)" >/etc/otono/v3.env # no newline at the end
run; ok "the second run ends well" test $code -eq 0; show
ok "same database password" test "$(dbpass)" = "$first"
ok "the panel can sign in to the database" signs_in
ok "the administrator has the password that is shown" test "$(admin)" = "$pass"
ok "it is shown" grep -qF "$pass" <<<"$out"
ok "and no longer on disk" no grep -q OTONO_ADMIN_PASSWORD /etc/otono/v3.env
ok "own lines stay in v3.env" grep -q OTONO_COMPANY_NOTE=mine /etc/otono/v3.env
ok "panel ports are open" fwhas '2087/tcp'
ok "only missing packages are installed" no grep -q mariadb-server /state/dnf
ok "the missing one is" grep -q php-bcmath /state/dnf

echo "== again on a working panel"
/usr/bin/firewall-offline-cmd --remove-port=2087/tcp >/dev/null 2>&1
before=$(cd /etc && find otono firewalld -type f -exec sha256sum {} + | sort)
owner=$(stat -c '%U %a' /opt/otono-v3/state)
: >/state/calls; : >/state/fwcalls; echo two >/state/version
run; ok "it ends well" test $code -eq 0; show
ok "settings, keys and firewall are the same" test "$(cd /etc && find otono firewalld -type f -exec sha256sum {} + | sort)" = "$before"
ok "the running firewall was not touched" test ! -s /state/fwcalls
ok "no web or mail service was started" no grep -qE 'httpd|postfix|firewalld.*--now|--now.*firewalld' /state/calls
ok "the new binaries are in" grep -qa two /usr/local/bin/otonod
ok "both services restarted" grep -qx 'restart otonod' /state/calls
ok "the old binary is kept" grep -qa one /root/otono-bin-backup-*/otonod
ok "no new password is shown" no grep -q 'Password: ' <<<"$out"
ok "the panel's own folder stays its own" test "$(stat -c '%U %a' /opt/otono-v3/state)" = "$owner"
ok "deploy/ is root's" test "$(stat -c %U /opt/otono-v3/deploy/install.sh)" = root

echo "== other cases"
out=$(bash /opt/otono-v3/deploy/install.sh 2>&1); code=$?
ok "started from /opt/otono-v3 it fails only at the unsigned release" no grep -q 'same file' <<<"$out"
OTONO_DB_PASSWORD=somethingelse123 run; ok "another database password is refused" test $code -ne 0
ok "and changes nothing" signs_in
OTONO_ADMIN_ALLOW=203.0.113.7 run; ok "OTONO_ADMIN_ALLOW on an update" test $code -eq 0; show
ok "2087 only from there" fwhas 'source address="203.0.113.7" port port="2087"'
ok "2087 and 2089 closed to others" no fwhas '^ *ports:.*(2087|2089)'
OTONO_ADMIN_ALLOW='1.2.3.4;x' run; ok "a bad address stops before anything" grep -q 'bad address' <<<"$out"
mkdir -p /var/lib/otono/webstack; touch /var/lib/otono/webstack/in-progress
run; ok "refused during a web stack switch" test $code -ne 0; rm /var/lib/otono/webstack/in-progress
mv /etc/otono/v3.env /state/env; run; ok "a panel without v3.env is refused" grep -q 'is gone' <<<"$out"; mv /state/env /etc/otono/v3.env
touch /state/mysql-broken; run; ok "a database that does not answer is no empty one" test $code -ne 0; rm /state/mysql-broken

if [ -f /usr/share/roundcubemail/SQL/mysql.initial.sql ]; then
	echo "== email-suite.sh"
	suite() { out=$(bash /src/deploy/email-suite.sh 2>&1); code=$?; }
	rc() { /usr/bin/mysql -N -e "$1" roundcube; }
	webpass() { sed -n "s#.*mysql://roundcube:\([^@]*\)@.*#\1#p" /etc/roundcubemail/config.inc.php; }
	# An import that stopped half way.
	/usr/bin/mysql -e "CREATE DATABASE roundcube; USE roundcube; CREATE TABLE session(a INT); CREATE TABLE system(name VARCHAR(64), value TEXT)"
	suite; ok "tables without a version: refused" test $code -ne 0
	ok "and nothing is dropped" test "$(rc "SHOW TABLES" | wc -l)" = 2
	/usr/bin/mysql -e "DROP DATABASE roundcube"
	suite; ok "on a new database it ends well" test $code -eq 0; show
	ok "the schema is complete" test "$(rc 'SELECT COUNT(*) FROM `system`')" = 1
	ok "the settings are PHP" php -l /etc/roundcubemail/config.inc.php
	rc "INSERT INTO users(username,mail_host,created) VALUES ('a@b.test','localhost',NOW())"
	echo "// mine" >>/etc/roundcubemail/config.inc.php
	sum=$(sha256sum /etc/roundcubemail/config.inc.php)
	suite; ok "again: it ends well" test $code -eq 0; show
	ok "same settings" test "$(sha256sum /etc/roundcubemail/config.inc.php)" = "$sum"
	ok "webmail's users stay" test "$(rc 'SELECT COUNT(*) FROM users')" = 1
	ok "webmail can sign in to the database" /usr/bin/mysql -uroundcube -p"$(webpass)" roundcube -e 'SELECT 1'
	rc 'DELETE FROM `system`'
	suite; ok "users but no version: refused" test $code -ne 0
	ok "and the users stay" test "$(rc 'SELECT COUNT(*) FROM users')" = 1
fi
[ $failed = 0 ] && echo "all good"
exit $failed

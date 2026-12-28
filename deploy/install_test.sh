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
tls_auth() { [ "$(postconf -h smtpd_tls_auth_only)" = "$1" ]; }
# A server without the panel.
rm -rf /etc/otono /opt/otono-v3 /usr/local/bin/otono* /var/lib/otono /var/backups/otono /etc/roundcubemail/config.inc.php \
	/etc/firewalld/zones/* /root/otono-*
postconf -X smtpd_sasl_auth_enable smtpd_tls_auth_only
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
[ -e /state/up ] && echo "{\"status\":\"ok\",\"version\":\"$(cat /state/runs 2>/dev/null)\"}"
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
# php-bcmath is missing. MariaDB is there under another name, as after the panel's upgrade.
echo '[[ "$*" == *php-bcmath* || "$*" == *mariadb-server* ]] && exit 1; exit 0' >$S/rpm
echo 'echo "hostnamectl $*" >>/state/calls' >$S/hostnamectl
for n in semanage sleep ausearch systemd-tmpfiles ss; do echo : >$S/$n; done
for f in $S/*; do head -c 2 "$f" | grep -q '#!' || sed -i '1i #!/bin/bash' "$f"; done
chmod 755 $S/*
export PATH=$S:$PATH OTONO_RELEASE_DIR=/rel
# A release without its signature check, and webmail without Radicale.
cat >/src/deploy/release-verify.sh <<'X'
for b in otonod otono-agent; do printf '\x7fELF %s\n' "$(cat /state/version)" >"$2/$b"; done
[ ! -e /state/release ] || cp /state/release "$2/version"
X
echo 'exit 0' >/src/deploy/radicale.sh
echo one >/state/version
install -d -o mysql -g mysql /db /run/mariadb
mariadb-install-db --no-defaults --user=mysql --datadir=/db --auth-root-authentication-method=socket >/dev/null 2>&1
/usr/libexec/mariadbd --no-defaults --user=mysql --datadir=/db --socket=/var/lib/mysql/mysql.sock --innodb-buffer-pool-size=16M --performance-schema=0 --port=3306 --bind-address=127.0.0.1 >/state/db.log 2>&1 &
for _ in $(seq 30); do /usr/bin/mysql -uroot -e 'SELECT 1' >/dev/null 2>&1 && break; /usr/bin/sleep 1; done
[ "$(/usr/bin/mysql -uroot -N -e 'SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name="otono_v3"')" = 0 ] || { echo "not an empty MariaDB: stop"; exit 1; }


fwhas() { /usr/bin/firewall-offline-cmd --list-all 2>/dev/null | grep -qE -- "$1"; }
show() { [ $failed = 0 ] || echo "$out" | sed -E 's/(Password: +)[^ ]+/\1***/' | tail -15; }
echo "== the list of packages, which an update from the panel compares"
listed() { bash /src/deploy/install.sh --packages; }
mkdir -p /etc/otono
ok "all services" bash -c 'grep -qx dovecot <<<"$0" && grep -qx nfs-utils <<<"$0"' "$(listed)"
echo OTONO_PANEL_ONLY=1 >/etc/otono/v3.env
ok "the panel only" bash -c 'grep -qx httpd <<<"$0" && ! grep -qx dovecot <<<"$0"' "$(listed)"
rm /etc/otono/v3.env; touch /etc/otono/dns-only
ok "DNS only" bash -c 'grep -qx bind <<<"$0" && ! grep -qx httpd <<<"$0"' "$(listed)"
rm -rf /etc/otono
ok "nothing was installed or changed" test ! -e /state/dnf -a ! -e /state/calls
echo "== a server that joins a panel (join.sh, install.sh in node mode)"
# The panel is a stand-in for curl: it answers the join routes from files, signs the request
# with a CA of its own and notes what it was sent.
mkdir -p /panel/ca /src/bin
openssl req -x509 -newkey rsa:2048 -nodes -keyout /panel/ca/ca.key -out /panel/ca/ca.crt -subj /CN=test-ca -days 2 2>/dev/null
printf '\x7fELF agent\n' >/src/bin/otono-agent
tar -czf /panel/bundle.tar.gz -C /src deploy/install.sh deploy/otono-agent.service deploy/otono-tmpfiles.conf bin/otono-agent
mv $S/curl /state/curl.panel
cat >$S/curl <<'X'
#!/bin/bash
out=/proc/self/fd/1 data="" url="" cfg="" # the copy has no /dev/stdout
while [ $# -gt 0 ]; do
	case "$1" in
	-o) out=$2; shift ;; -d) data=$2; shift ;; -K) cfg=$2; shift ;; -m | -H) shift ;;
	http*) url=$1 ;;
	esac
	shift
done
grep -q 'pinnedpubkey = "sha256//' "$cfg" && grep -q '^insecure' "$cfg" || { echo "no pin" >&2; exit 2; }
echo "$url $data" | cut -c1-200 >>/state/panel
[ -e /state/panel-down ] && exit 22
case "$url" in
*/join/progress) echo '{"ok":true}' >"$out" ;;
*/join/bundle) cp /panel/bundle.tar.gz "$out" ;;
*/join/csr)
	# Once per command, as the panel does.
	[ -e /state/csr-refused -o -e /state/signed ] && { echo '{"error":{"message":"used already"}}' >"$out"; exit 22; }
	jq -r .csr "${data#@}" >/panel/in.csr
	printf 'subjectAltName=IP:192.0.2.9\n' >/panel/ext
	/usr/bin/openssl x509 -req -in /panel/in.csr -CA /panel/ca/ca.crt -CAkey /panel/ca/ca.key -CAcreateserial -days 2 -extfile /panel/ext -out /panel/out.crt 2>/dev/null
	[ -e /state/wrong-cert ] && cp /panel/ca/ca.crt /panel/out.crt
	[ -e /state/wrong-cert ] || touch /state/signed
	jq -n --rawfile ca /panel/ca/ca.crt --rawfile crt /panel/out.crt '{caCert:$ca, serverCert:$crt, panelAddresses:["192.0.2.1","2001:db8::1"]}' >"$out" ;;
*/join/status)
	fp=""; [ -e /state/signed ] && fp="sha256:$(/usr/bin/openssl x509 -noout -fingerprint -sha256 -in /panel/out.crt | sed 's/.*=//; s/://g' | tr A-F a-f)"
	st=joining; [ -e /state/joined ] && st=online
	role=hosting; [ -e /state/dns-role ] && role=dns
	echo '{"status":"'$st'","role":"'$role'","problem":"connection refused","fingerprint":"'"$fp"'","os":"'"$(cat /state/os)"'"}' >"$out" ;;
esac
X
# The copy's / is a small disk in memory and has no systemd of its own.
printf '#!/bin/bash\necho; echo "x 1 1 99999 1 /"\n' >$S/df
chmod 755 $S/curl $S/df
mkdir -p /run/systemd/system
sed -n 's/^VERSION_ID="\{0,1\}\([0-9]*\).*/\1/p' /etc/os-release >/state/os
PINV="sha256//$(printf 'a%.0s' $(seq 43))="
TOK=$(printf 'b%.0s' $(seq 64))
join() { out=$(bash /src/deploy/join.sh "${1-https://panel.test:2087}" "$PINV" "$TOK" 2>&1); code=$?; }
join "https://panel.test:2087/x y"; ok "half a command is refused" test $code -ne 0 -a ! -e /state/panel
touch /state/panel-down; join; ok "a command the panel does not know stops before anything is installed" test $code -ne 0 -a ! -e /etc/otono
rm /state/panel-down
mkdir -p /etc/otono; touch /etc/otono/v3.env
join; ok "a server with a panel of its own is refused" grep -q 'Panel of its own' <<<"$out"
ok "and the panel is told" grep -q 'join/progress.*Stopped' /state/panel
rm -rf /etc/otono
echo 7 >/state/os; join; ok "another system version than the panel's is refused" bash -c 'grep -q "panel version 7" <<<"$0" && [ ! -e /etc/otono ]' "$out"
sed -n 's/^VERSION_ID="\{0,1\}\([0-9]*\).*/\1/p' /etc/os-release >/state/os
touch /state/csr-refused; join; ok "it stops when the panel issues no certificate" test $code -ne 0
ok "installed as a node meanwhile" test "$(cat /etc/otono/role 2>/dev/null)" = node
ok "no panel, no panel database, no settings file" test ! -e /usr/local/bin/otonod -a ! -e /etc/otono/v3.env -a "$(/usr/bin/mysql -uroot -N -e 'SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name="otono_v3"')" = 0
ok "the agent is installed and started, the panel service is not" bash -c 'grep -q "restart otono-agent" /state/calls && ! grep -q otonod /state/calls'
ok "web is open, the panels' ports are not" bash -c "/usr/bin/firewall-offline-cmd --list-all | grep -q 'services:.*http' && ! /usr/bin/firewall-offline-cmd --list-all | grep -qE '2083|2087'"
ok "port 25 takes no password without TLS on a new node" tls_auth yes
ok "no key was kept without a certificate" test ! -e /etc/otono/agent-tls/server.key
rm /state/csr-refused
touch /state/wrong-cert; join; ok "a certificate for another key is refused" test $code -ne 0 -a ! -e /etc/otono/agent-tls/server.key
rm /state/wrong-cert
join; ok "it stops when the panel cannot reach the server" grep -q 'port 7443' <<<"$out"; show
ok "and says what the panel saw" grep -q 'connection refused' <<<"$out"
sum=$(sha256sum /etc/otono/agent-tls/server.key)
touch /state/joined; join; ok "the same command again ends well" test $code -eq 0; show
ok "with the key and certificate of the first run" bash -c 'grep -q "has its certificate already" <<<"$0" && [ "$(sha256sum /etc/otono/agent-tls/server.key)" = "$1" ]' "$out" "$sum"
rm /state/signed /state/joined
join; ok "a new command does not go on with the old certificate" bash -c 'grep -q "Asking the panel" <<<"$0" && [ "$(sha256sum /etc/otono/agent-tls/server.key)" != "$1" ]' "$out" "$sum"
postconf -e smtpd_sasl_auth_enable=yes smtpd_tls_auth_only=no # mail is in use, and the administrator turned it off
touch /state/joined; join; ok "and joins" test $code -eq 0; show
ok "port 25 keeps the administrator's choice" tls_auth no
postconf -X smtpd_sasl_auth_enable
ok "the key is the server's own, closed to others" test "$(stat -c '%U:%G %a' /etc/otono/agent-tls/server.key)" = "root:root 600"
ok "the certificate belongs to it and to the panel's CA" bash -c 'openssl verify -CAfile /etc/otono/agent-tls/ca.crt /etc/otono/agent-tls/server.crt && [ "$(openssl x509 -pubkey -noout -in /etc/otono/agent-tls/server.crt)" = "$(openssl pkey -pubout -in /etc/otono/agent-tls/server.key)" ]'
ok "the key never went to the panel" no grep -q 'PRIVATE KEY' /state/panel /panel/in.csr
ok "mail and FTP are open, plain mailbox ports are not" bash -c "p=\$(/usr/bin/firewall-offline-cmd --list-ports); for w in 25 465 587 993 995 21 30000-30100; do [[ \" \$p \" == *\" \$w/tcp \"* ]] || exit 1; done; ! grep -qE '(^| )(110|143|3306)/' <<<\"\$p\""
ok "HTTP/3 is open" bash -c "/usr/bin/firewall-offline-cmd --list-ports | grep -qw 443/udp"
ok "the agent port is open to the panel only" bash -c "fwhas() { /usr/bin/firewall-offline-cmd --list-all | grep -qE -- \"\$1\"; }; fwhas 'source address=\"192.0.2.1\" port port=\"7443\"' && fwhas 'family=\"ipv6\" source address=\"2001:db8::1\"' && ! fwhas 'ports:.*7443'"
ok "the token is not left on disk" no grep -rqs "$TOK" /root /etc/otono /tmp
bash /src/deploy/install.sh >/dev/null 2>&1; ok "a panel is not installed over a node by accident" test ! -e /etc/otono/v3.env
# Back to a server without anything.
rm -rf /etc/otono /opt/otono-v3 /usr/local/bin/otono* /var/lib/otono /var/backups/otono /etc/firewalld/zones/* /root/otono-* /state/calls /state/fwcalls /state/dnf /state/fw

echo "== a server that only answers DNS"
touch /state/dns-role; rm -f /state/signed; : >/state/calls; : >/state/dnf
cp $S/rpm /state/rpm; printf '#!/bin/bash\nexit 1\n' >$S/rpm # nothing is installed yet
join; ok "it joins" test $code -eq 0; show
ok "with a name server and nothing of web, PHP, mail or databases" bash -c 'grep -qE "(^| )bind( |$)" /state/dnf && ! grep -qE "httpd|php|postfix|mariadb|dovecot|ftpd|opendkim|phpMyAdmin" /state/dnf'
ok "only the name server is started" bash -c 'grep -qx "enable --now firewalld named" /state/calls && ! grep -qE "mariadb|httpd|postfix" /state/calls'
ok "it is marked" test -e /etc/otono/dns-only -a "$(cat /etc/otono/role)" = node
ok "no web or mail port is open" bash -c '! /usr/bin/firewall-offline-cmd --list-all | grep -qE "services:.*http|ports:.*(25|993|2087)"'
rm /state/dns-role /state/signed; join; ok "it does not become a server for accounts" bash -c '[ $1 -ne 0 ] && grep -q "installed for DNS only" <<<"$0"' "$out" $code
mv /state/rpm $S/rpm
rm -rf /etc/otono /opt/otono-v3 /usr/local/bin/otono* /var/lib/otono /var/backups/otono /etc/firewalld/zones/* /root/otono-* /src/bin /state/calls /state/fwcalls /state/dnf /state/fw
rm -f $S/df
mv /state/curl.panel $S/curl
postconf -X smtpd_tls_auth_only

run() { out=$(bash /src/deploy/install.sh "$@" 2>&1); code=$?; }
val() { sed -n "s/^$1=//p" /etc/otono/v3.env; }
dbpass() { val OTONO_DB_DSN | sed 's/^otono://; s/@tcp.*//'; }
signs_in() { /usr/bin/mysql -h127.0.0.1 -uotono -p"$(dbpass)" otono_v3 -e 'SELECT 1'; }
admin() { /usr/bin/mysql -N otono_v3 -e 'SELECT p FROM users'; }

echo "== a server for the panel only (--panel-only)"
cp $S/rpm /state/rpm; printf '#!/bin/bash\nexit 1\n' >$S/rpm # nothing is installed yet
run --panel; ok "an option it does not know is refused" test $code -ne 0 -a ! -e /etc/otono
for bad in 192.0.2.300 10.0.0.1 ns1.example.com 198.51.100.5,198.51.100.5 2001:db8:::1 ::1 '198.51.100.5;id'; do
	run --all "--dns-servers=$bad"; ok "DNS servers $bad are refused" test $code -ne 0 -a ! -e /etc/otono
done
refused() { local what=$1; shift; run "$@"; ok "$what is refused" test $code -ne 0 -a ! -e /etc/otono; }
refused "--all with --panel-only" --all --panel-only
refused "DNS without what the server is for" --dns=local
refused "servers for accounts without --panel-only" --all --account-servers=198.51.100.9
refused "a server for accounts that is this machine" --panel-only --account-servers=127.0.0.1
refused "one server for accounts and for DNS" --panel-only --account-servers=198.51.100.5 --dns-servers=198.51.100.5
refused "a host name without a domain" --all --hostname=panel
refused "a host name with a line break" --all "--hostname=panel.example.com
x"
refused "a bad e-mail address" --all --email=nobody
OTONO_NODE=1 run --panel-only; ok "not for a server that joins a panel" test $code -ne 0 -a ! -e /etc/otono
mv $S/dnf /state/dnf.ok; printf '#!/bin/bash\n[ "$1" != install ]\n' >$S/dnf; chmod 755 $S/dnf
run --panel-only --account-servers=10.0.0.7 --dns-servers=198.51.100.5,2001:db8::5; ok "a run that stops at the packages" test $code -ne 0 -a ! -e /etc/otono/v3.env
mv /state/dnf.ok $S/dnf
touch /state/panel-broken; OTONO_ADMIN_ALLOW=203.0.113.9 run --hostname=Panel.Example.com --email=me@example.com; ok "the next one, without the other options, stops half way" test $code -ne 0; rm /state/panel-broken
ok "the choice is in v3.env by then" test "$(val OTONO_PANEL_ONLY)" = 1 -a ! -e /etc/otono/install-choice
run; ok "goes on without the option" test $code -eq 0; show
hosting() { grep -qE '(^| )(dovecot|bind|named|pure-ftpd|opendkim|phpMyAdmin)( |$)' "$1"; }
ok "no mailbox, DNS, FTP or phpMyAdmin package" no hosting /state/dnf
ok "and none of those services" no hosting /state/calls
ok "the web server, PHP and Postfix are there" bash -c 'grep -qE "httpd.*php.*postfix" /state/dnf && grep -qx "enable --now firewalld httpd php-fpm postfix" /state/calls'
ok "port 25 takes no password without TLS" tls_auth yes
postconf -e smtpd_tls_auth_only=no
ok "it is written down" test "$(val OTONO_PANEL_ONLY)" = 1
ok "the wizard stays closed" test "$(val OTONO_SETUP)" = done
ok "the server has its name" bash -c 'grep -qx "hostnamectl set-hostname panel.example.com" /state/calls && grep -q " panel.example.com panel # otono-hostname$" /etc/hosts && grep -q localhost /etc/hosts'
ok "the administrator's address is kept" test "$(val OTONO_ADMIN_EMAIL)" = me@example.com
ok "the servers for accounts are kept and named at the end" bash -c '[ "$1" = 10.0.0.7 ] && grep -q "Servers for accounts 10.0.0.7" <<<"$0"' "$out" "$(val OTONO_ACCOUNT_SERVERS)"
ok "they may reach the panel" bash -c '/usr/bin/firewall-offline-cmd --list-all | grep -q "source address=\"10.0.0.7\" port port=\"2087\""'
ok "no mail or FTP port is open" bash -c '! /usr/bin/firewall-offline-cmd --list-all | grep -qE "[ ](25|21|993)/tcp"'
ok "the DNS servers are kept for the panel and named at the end" bash -c '[ "$1" = 198.51.100.5,2001:db8::5 ] && grep -q "DNS servers 198.51.100.5, 2001:db8::5" <<<"$0"' "$out" "$(val OTONO_DNS_SERVERS)"
ok "they may reach the panel" bash -c '/usr/bin/firewall-offline-cmd --list-all | grep -q "source address=\"198.51.100.5\" port port=\"2087\""'
run --all; ok "it does not get the other services by option" test $code -ne 0 -a "$(val OTONO_PANEL_ONLY)" = 1
run --panel-only --account-servers=10.0.0.7 --dns-servers=198.51.100.5,2001:db8::5 --email=me@example.com; ok "the same command again is an update" test $code -eq 0
run --hostname=other.example.com; ok "an installed panel does not take another name" test $code -ne 0
run --dns-servers=198.51.100.7; ok "an installed panel does not take others" test $code -ne 0 -a "$(val OTONO_DNS_SERVERS)" = 198.51.100.5,2001:db8::5
/usr/bin/sleep 1 # each update names its backup by the second
: >/state/dnf; run; ok "an update brings nothing else in" bash -c 'exit $0' $code
ok "no hosting package after the update" no hosting /state/dnf
ok "nor does it change what port 25 takes" tls_auth no
ok "webmail and calendars are refused there" no bash /src/deploy/email-suite.sh
/usr/bin/mysql -e "DROP DATABASE otono_v3; DROP USER otono@localhost"
rm -rf /etc/otono /opt/otono-v3 /usr/local/bin/otono* /var/lib/otono /var/backups/otono /etc/firewalld/zones/* /root/otono-* /state/calls /state/fwcalls /state/dnf /state/fw /state/up
echo "== without options: the panel alone, its wizard asks for the rest"
touch /state/mysql-broken; run; ok "a run that stops" test $code -ne 0; rm /state/mysql-broken
ok "keeps that choice" grep -qx mode=wizard /etc/otono/install-choice
run; ok "the next one ends well" test $code -eq 0; show
ok "no mailbox, DNS, FTP or phpMyAdmin package or service" bash -c '! grep -qE "(^| )(dovecot|bind|named|pure-ftpd|opendkim|phpMyAdmin)( |$)" /state/dnf /state/calls'
ok "the panel opens its wizard" bash -c '[ "$0" = wizard ] && [ "$1" = 1 ]' "$(val OTONO_SETUP)" "$(val OTONO_PANEL_ONLY)"
ok "nothing was asked, and the wizard is named" grep -q 'setup wizard asks what this server is for' <<<"$out"
ok "the password is shown" grep -q 'Password: ' <<<"$out"
sed -i 's/^OTONO_PANEL_ONLY=1/OTONO_PANEL_ONLY=0/' /etc/otono/v3.env # as the agent leaves it (server_hosting.go)
: >/state/dnf; run; ok "an update does not name the wizard again" no grep -q 'setup wizard asks what' <<<"$out"
ok "after the wizard put everything here, an update keeps it" bash -c '[ $0 -eq 0 ] && grep -q dovecot /state/dnf' $code
/usr/bin/mysql -e "DROP DATABASE otono_v3; DROP USER otono@localhost"
rm -rf /etc/otono /opt/otono-v3 /usr/local/bin/otono* /var/lib/otono /var/backups/otono /etc/firewalld/zones/* /root/otono-* /state/calls /state/fwcalls /state/dnf /state/fw /state/up
mv /state/rpm $S/rpm
postconf -X smtpd_tls_auth_only

echo "== a first run that stops half way (the database goes away)"
touch /state/mysql-broken; run --all --dns=local; ok "it stops" test $code -ne 0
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
ok "mail and FTP ports as well" bash -c "p=\$(/usr/bin/firewall-offline-cmd --list-ports); for w in 25 465 587 993 995 21 30000-30100; do [[ \" \$p \" == *\" \$w/tcp \"* ]] || exit 1; done"
ok "port 25 takes no password without TLS with all services" tls_auth yes
ok "all services, without the wizard" test "$(val OTONO_PANEL_ONLY)" = 0 -a "$(val OTONO_SETUP)" = done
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
run --panel-only; ok "a panel with all services does not become one for the panel only" bash -c '[ $0 -ne 0 ] && ! grep -q OTONO_PANEL_ONLY=1 /etc/otono/v3.env' $code
OTONO_DB_PASSWORD=somethingelse123 run; ok "another database password is refused" test $code -ne 0
ok "and changes nothing" signs_in
OTONO_ADMIN_ALLOW=203.0.113.7 run; ok "OTONO_ADMIN_ALLOW on an update" test $code -eq 0; show
ok "2087 only from there" fwhas 'source address="203.0.113.7" port port="2087"'
ok "2087 and 2089 closed to others" no fwhas '^ *ports:.*(2087|2089)'
OTONO_ADMIN_ALLOW='1.2.3.4;x' run; ok "a bad address stops before anything" grep -q 'bad address' <<<"$out"
echo 3.0.9 >/state/runs; echo 3.0.8 >/state/release; : >/state/calls
sum=$(sha256sum /usr/local/bin/otonod /etc/systemd/system/otonod.service /opt/otono-v3/deploy/install.sh)
run; ok "a release older than the running panel is refused" bash -c '[ $0 -ne 0 ] && grep -q "runs 3.0.9 and the release is 3.0.8" <<<"$1"' $code "$out"
ok "and changes nothing" bash -c '[ "$(sha256sum /usr/local/bin/otonod /etc/systemd/system/otonod.service /opt/otono-v3/deploy/install.sh)" = "$0" ] && ! grep -q restart /state/calls && [ -z "$(ls -d /root/otono-install.* 2>/dev/null)" ]' "$sum"
echo 3.0.10 >/state/release; run; ok "a newer one goes in (3.0.10 after 3.0.9)" test $code -eq 0
/usr/bin/sleep 1 # each update names its backup by the second
echo 3.0.10 >/state/runs; run; ok "the same version again is a repair" test $code -eq 0; show
rm /state/runs /state/release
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

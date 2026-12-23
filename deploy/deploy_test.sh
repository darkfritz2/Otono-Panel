#!/usr/bin/env bash
# Tries deploy.sh's rollback in a scratch folder with stand-ins for systemctl, curl and the
# database tools: it touches no service and no real program. Run as root: bash deploy/deploy_test.sh
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d /root/deploy-test.XXXXXX)
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/bin" "$T/stub" "$T/new" "$T/root"
sed -e "s#^BIN_DIR=.*#BIN_DIR=$T/bin#" -e "s#/root/otono-bin-backup#$T/root/backup#" \
	-e "s#/etc/systemd/system#$T/systemd#g" -e "s#^ETC_DIR=.*#ETC_DIR=$T/etc#" "$HERE/deploy.sh" >"$T/deploy.sh"
grep -q "^ETC_DIR=$T/etc" "$T/deploy.sh" || { echo "deploy.sh changed: this test would read the real /etc/otono"; exit 1; }
mkdir -p "$T/etc/agent-tls"; : >"$T/etc/v3.env" # a panel with the default settings
grep -q "^BIN_DIR=$T/bin" "$T/deploy.sh" || { echo "deploy.sh changed: this test would touch real files"; exit 1; }

# systemctl: restarting a service whose program says "bad" fails; "dead" starts and stops again.
cat >"$T/stub/systemctl" <<EOF
#!/usr/bin/env bash
echo "\$*" >>"$T/calls"
case "\$1" in
restart) ! grep -q bad "$T/bin/\$2" ;;
show) echo 42 ;;
is-active) ! grep -q dead "$T/bin/\$3" ;;
esac
EOF
echo 'echo "{\"status\":\"ok\"}"' >"$T/stub/curl"
cat >"$T/stub/mysql" <<EOF
case "\$*" in
*schema_migrations*) cat "$T/migrations" ;;
*HEX*) [ ! -e "$T/nosecrets" ] && echo "UPDATE secrets" ;;
*) echo "restore \$(cat)" >>"$T/calls" ;;
esac
EOF
echo '[ ! -e "'"$T"'/nodump" ] && echo "-- dump"' >"$T/stub/mysqldump"
echo ':' >"$T/stub/ausearch"
echo ':' >"$T/stub/sleep"
for f in curl mysql mysqldump ausearch sleep; do sed -i '1i #!/usr/bin/env bash' "$T/stub/$f"; done
chmod 755 "$T/stub/"*

failed=0
reset() {
	rm -rf "$T/root/"* "$T/bin/"* "$T/nodump" "$T/nosecrets"
	: >"$T/calls"
	echo 7 >"$T/migrations"
	for n in otonod otono-agent; do
		printf '\x7fELF old\n' >"$T/bin/$n"
		printf '\x7fELF new\n' >"$T/new/$n"
	done
}
run() { out=$(PATH="$T/stub:$PATH" bash "$T/deploy.sh" -d "$T/new" otonod otono-agent 2>&1); code=$?; }
check() { # name, wanted exit code, wanted program text
	if [ "$code" = "$2" ] && grep -qa "$3" "$T/bin/otonod" && grep -qa "$3" "$T/bin/otono-agent" && ! ls "$T/bin/"*.new >/dev/null 2>&1; then
		echo "ok   $1"
	else
		echo "FAIL $1 (exit $code)"; echo "$out"; failed=1
	fi
}

reset; run; check "a good deploy stays" 0 new
reset; printf '\x7fELF new bad\n' >"$T/new/otonod"; run; check "second restart fails: both back" 1 old
grep -A2 "stop otonod" "$T/calls" | tr '\n' ' ' | grep -q "stop otonod restore UPDATE secrets UPDATE secrets" || { echo "FAIL the secrets are not put back while otonod is stopped"; cat "$T/calls"; failed=1; }
reset; touch "$T/nosecrets"; run; check "no copy of the secrets: nothing changed" 1 old
reset; printf '\x7fELF new dead\n' >"$T/new/otono-agent"; run; check "unhealthy: both back" 1 old
reset; printf '#!/bin/bash\n[[ "$*" == *new/otonod* ]] && [ ! -e "%s/once" ] && { touch "%s/once"; exit 1; }\nexec /usr/bin/install "$@"\n' "$T" "$T" >"$T/stub/install"; chmod 755 "$T/stub/install"
run; check "an install fails: both back" 1 old; rm -f "$T/stub/install" "$T/once"
reset; touch "$T/nodump"; run; check "no database dump: nothing changed" 1 old
grep -q restart "$T/calls" && { echo "FAIL a service was restarted without a dump"; failed=1; }
reset; printf '\x7fELF new bad\n' >"$T/new/otonod"
sed -i "s#^restart) #restart) echo 8 >$T/migrations; #" "$T/stub/systemctl"; run; check "a migration was applied: both back" 1 old
grep -q "migrations: 7 before, 8 now" <<<"$out" || { echo "FAIL the migration is not named"; echo "$out"; failed=1; }

# A server without a panel: no v3.env, only the agent, asked on its socket.
rm -f "$T/etc/v3.env"; echo node >"$T/etc/role"; : >"$T/etc/agent-tls/server.crt"
printf '#!/usr/bin/env bash\necho ping >>"%s/calls"; [ ! -e "%s/noping" ]\n' "$T" "$T" >"$T/stub/python3"
printf '#!/usr/bin/env bash\n[ -e "%s/noport" ] || echo LISTEN\n' "$T" >"$T/stub/ss"
echo 'echo "curl was called on a node" >&2; exit 1' >"$T/stub/curl"; sed -i '1i #!/usr/bin/env bash' "$T/stub/curl"
chmod 755 "$T/stub/"*
node() { out=$(PATH="$T/stub:$PATH" bash "$T/deploy.sh" -d "$T/new" "$@" 2>&1); code=$?; }
agent() { # name, wanted exit code, wanted program text; otonod must stay as it was
	if [ "$code" = "$2" ] && grep -qa "$3" "$T/bin/otono-agent" && grep -qa old "$T/bin/otonod" && ! ls "$T/bin/"*.new >/dev/null 2>&1; then
		echo "ok   $1"
	else
		echo "FAIL $1 (exit $code)"; echo "$out"; failed=1
	fi
}
reset; node otono-agent; agent "node: a good deploy stays" 0 new
grep -q ping "$T/calls" || { echo "FAIL node: the agent was not asked"; failed=1; }
grep -q "restart otonod" "$T/calls" && { echo "FAIL node: otonod was restarted"; failed=1; }
reset; node otonod otono-agent; agent "node: otonod is refused, nothing changed" 1 old
reset; touch "$T/noping"; node otono-agent; agent "node: the agent does not answer: back" 1 old; rm -f "$T/noping"
reset; touch "$T/noport"; node otono-agent; agent "node: the port for the panel is closed: back" 1 old; rm -f "$T/noport"
rm -f "$T/etc/role"; reset; node otono-agent; agent "node without a role file (no v3.env): a good deploy stays" 0 new
rm -f "$T/etc/agent-tls/server.crt"; touch "$T/noport"; reset; node otono-agent; agent "node that has not joined yet: no port asked for" 0 new
exit $failed

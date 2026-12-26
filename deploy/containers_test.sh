#!/usr/bin/env bash
# Live test of container apps (docs/CONTAINERS.md) with a throwaway account, through the agent socket.
# It needs Podman on the server, which is the owner's decision. It downloads two small images,
# changes no site and no database, and removes the account at the end. Run as root:
#   bash deploy/containers_test.sh [/home|/home2]
# A real pull from a private registry is tested too when these are exported (not on the command line):
#   ZZ_PRIVATE_IMAGE=registry.example.com/name:tag (any image that answers on port 80) ZZ_PRIVATE_USER= ZZ_PRIVATE_PASSWORD=
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
BASE=${1:-/home}
U=zzctest; N=zzctest2; OTHER=zzcother
P1=31991; P2=31992
command -v podman >/dev/null || { echo "Podman is not installed: an administrator turns containers on first"; exit 1; }
for u in $U $N $OTHER; do id "$u" >/dev/null 2>&1 && { echo "the user $u exists: stop"; exit 1; }; done
for p in $P1 $P2 31994; do ss -Hltn "sport = :$p" | grep -q . && { echo "port $p is in use: stop"; exit 1; }; done

failed=0
ok() { echo "ok    $1"; }
bad() { echo "FAIL  $1"; failed=1; }
check() { local name=$1 out; shift; if out=$("$@" 2>&1); then ok "$name"; else bad "$name: $(tail -n 2 <<<"$out")"; fi; }
refuse() { local name=$1; shift; if "$@" >/dev/null 2>&1; then bad "$name"; else ok "$name"; fi; }
agent() { # <operation> <payload>: prints the answer, fails when the agent refuses
  python3 - "$1" "$2" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(1900)
s.connect("/run/otono/agent.sock")
s.sendall(json.dumps({"op": sys.argv[1], "payload": json.loads(sys.argv[2])}).encode() + b"\n")
answer = json.loads(s.makefile().readline())
print(json.dumps(answer.get("result") if answer.get("ok") else answer.get("error")))
sys.exit(0 if answer.get("ok") else 1)
PY
}
denials() { ausearch --input-logs -m avc -ts today </dev/null 2>/dev/null | grep denied | grep -o 'comm="[^"]*"' | sort | uniq -c; }
answers() { for _ in $(seq 20); do curl -fsS -m 5 -o /dev/null "http://127.0.0.1:$1/" 2>/dev/null && return 0; sleep 1; done; return 1; }
active() { systemctl is-active --quiet "$1"; }
who() { echo "\"username\":\"$1\",\"homeDir\":\"$BASE/$1\""; }
deploy() { # <user> <id> <name> <image> <host port> <container port> <number> <volumes> <link>
  agent container.deploy "{$(who "$1"),\"id\":$2,\"name\":\"$3\",\"image\":\"$4\",\"port\":$5,\"containerPort\":$6,\"runAs\":$7,\"memoryMb\":128,\"cpuPct\":50,\"volumes\":$8,\"linkPort\":$9,\"env\":[{\"name\":\"ZZ_SECRET\",\"value\":\"zz-value-1\",\"secret\":true}]}"
}
control() { agent container.control "{$(who "$1"),\"name\":\"$2\",\"action\":\"$3\"${4:-}}"; }

cleanup() {
  for u in $U $N $OTHER; do
    id "$u" >/dev/null 2>&1 && agent account.terminate "{$(who "$u"),\"domain\":\"$u.test\"}" >/dev/null
  done
  for u in $U $N $OTHER; do id "$u" >/dev/null 2>&1 && echo "LEFT BEHIND: user $u"; done
  systemctl list-units --all --no-legend "otono-app-zzc*" | grep . && echo "LEFT BEHIND: the units above"
  ls /etc/systemd/system/otono-app-zzc* /etc/otono/containers/99000[124].env 2>/dev/null && echo "LEFT BEHIND: the files above"
  [ -n "${uid:-}" ] && [ -e "/run/otono-containers/$uid" ] && echo "LEFT BEHIND: /run/otono-containers/$uid"
  true
}
trap cleanup EXIT
before=$(denials)
quiet=$(systemctl is-enabled podman.socket 2>/dev/null)

for u in $U $OTHER; do agent account.create "{$(who "$u"),\"domain\":\"$u.test\"}" >/dev/null || { bad "account $u"; exit 1; }; done
uid=$(id -u $U)
web=otono-app-$U-web; hello=otono-app-$U-hello

echo "== two containers"
deploy $U 990001 web docker.io/nginxinc/nginx-unprivileged:alpine $P1 8080 101 '[{"folder":"tmp","path":"/tmp"}]' 0 || { bad "web does not start"; journalctl -u $web -n 20 --no-pager; exit 1; }
deploy $U 990002 hello docker.io/traefik/whoami:latest $P2 80 0 '[]' $P1 || bad "hello does not start"
check "web answers" answers $P1
check "hello answers" answers $P2
refuse "the port is closed on the public address" curl -fsS -m 5 "http://$(hostname -I | cut -d' ' -f1):$P1/"
[ "$(ss -Hltn "sport = :$P1" | awk '{print $4}' | sort -u)" = "127.0.0.1:$P1" ] && ok "listens on 127.0.0.1 only" || bad "listens on 127.0.0.1 only"
[ "$(systemctl is-enabled podman.socket 2>/dev/null)" = "$quiet" ] && ! systemctl is-active --quiet podman.socket && ok "no podman socket" || bad "no podman socket"

echo "== confinement"
main=$(systemctl show "$web" -p MainPID --value)
[ "$(ps -o uid= -p "$main" | tr -d ' ')" = "$uid" ] && ok "conmon runs as the account" || bad "conmon runs as the account"
group=/sys/fs/cgroup$(systemctl show "$web" -p ControlGroup --value)
[ "$(cat "$group/memory.max")" = $((128 << 20)) ] && ok "memory limit" || bad "memory limit"
pasta=$(pgrep -u "$uid" pasta | head -1)
[ "$(cat /proc/$pasta/oom_score_adj)" = 0 ] && ok "out of memory does not end pasta first" || bad "out of memory does not end pasta first"
inside() { nsenter -t "$(pgrep -u "$uid" nginx | head -1)" -n -- bash -c "exec 3<>/dev/tcp/$1/$2"; }
check "reaches the server's public address" timeout 5 bash -c "$(declare -f inside); uid=$uid; inside $(hostname -I | cut -d' ' -f1) 443"
for a in 127.0.0.1 10.0.2.2 169.254.1.2; do
  refuse "another app's port through $a" timeout 3 bash -c "$(declare -f inside); uid=$uid; inside $a $P2"
done
for pid in $(find "$group" -name cgroup.procs -exec cat {} +); do
  label=$(cat /proc/$pid/attr/current 2>/dev/null | tr -d '\0')
  case $(cat /proc/$pid/comm 2>/dev/null) in
  nginx)
    [ "$(cat /proc/$pid/oom_score_adj)" = 500 ] && ok "out of memory ends the container's program" || bad "out of memory ends the container's program"
    [[ $label == *:container_t:* ]] && ok "SELinux type container_t" || bad "SELinux type: $label"
    grep -q '^NoNewPrivs:.*1' /proc/$pid/status && ok "no new privileges" || bad "no new privileges"
    grep -q '^Seccomp:.*2' /proc/$pid/status && ok "seccomp filter" || bad "seccomp filter"
    [ "$(awk '/^Uid:/{print $2}' /proc/$pid/status)" = "$uid" ] && ok "the program is the account on the server" || bad "the program is another user"
    ;;
  esac
done
refuse "the secret is in no unit file or command line" sh -c "grep -rl zz-value-1 /etc/systemd/system; ps axww -o args | grep -v grep | grep zz-value-1"
refuse "another account cannot read the variables" runuser -u $OTHER -- cat /etc/otono/containers/990001.env
refuse "another account cannot read the data" runuser -u $OTHER -- ls "$BASE/$U/containers/web/tmp"
find "$BASE/$U/containers" ! -uid "$uid" | grep -q . && bad "every data file belongs to the account" || ok "every data file belongs to the account"
refuse "a path outside the app's folder" deploy $U 990001 web docker.io/nginxinc/nginx-unprivileged:alpine $P1 8080 101 '[{"folder":"../..","path":"/x"}]' 0
refuse "another account's name" agent container.control "{\"username\":\"$OTHER\",\"homeDir\":\"$BASE/$U\",\"name\":\"web\",\"action\":\"stop\"}"
refuse "a connection to a port of nobody" deploy $OTHER 990003 x docker.io/traefik/whoami:latest 31993 80 0 '[]' $P1

echo "== private registries"
private() { # <image> <registry>: a deploy with a login; user and password come from the environment
  agent container.deploy "$(IMAGE=$1 REGISTRY=$2 NAME=$U HOME_DIR=$BASE/$U python3 -c '
import json, os
e = os.environ
print(json.dumps({"username": e["NAME"], "homeDir": e["HOME_DIR"], "id": 990004, "name": "private", "image": e["IMAGE"], "port": 31994, "containerPort": 80, "runAs": 0,
  "memoryMb": 128, "cpuPct": 50, "volumes": [], "env": [], "panelAddresses": [],
  "registryLogin": {"registry": e["REGISTRY"], "username": e.get("ZZ_PRIVATE_USER") or "zz", "password": e.get("ZZ_PRIVATE_PASSWORD") or "zz-value-2"}}))')"
}
refuse "a registry on this server's 127.0.0.1" private 127.0.0.1/a:1 127.0.0.1
refuse "a registry with a port of this server" private localhost:2087/a:1 localhost
refuse "a registry name that leads to this server" private "$(hostname -f)/a:1" "$(hostname -f)"
refuse "a login for another registry than the image's" private docker.io/traefik/whoami:latest ghcr.io
refuse "a wrong login" env ZZ_PRIVATE_PASSWORD=zz-value-2 bash -c "$(declare -f agent private); BASE=$BASE U=$U; private ghcr.io/zz-not-there/zz:1 ghcr.io"
if [ -n "${ZZ_PRIVATE_IMAGE:-}" ]; then
  check "a private image" private "$ZZ_PRIVATE_IMAGE" "${ZZ_PRIVATE_IMAGE%%/*}"
  check "the private image answers" answers 31994
  if grep -rqF -- "$ZZ_PRIVATE_PASSWORD" /etc/systemd/system /etc/otono/containers "$BASE/$U/.config" "/run/otono-containers/$uid" 2>/dev/null; then bad "the login stays nowhere"; else ok "the login stays nowhere"; fi
  check "delete the private one" control $U private delete ",\"image\":\"$ZZ_PRIVATE_IMAGE\",\"deleteData\":true"
else
  echo "skip  a pull with a real login: export ZZ_PRIVATE_IMAGE, ZZ_PRIVATE_USER and ZZ_PRIVATE_PASSWORD"
fi
[ -z "$(ls -A /run/otono-registry 2>/dev/null)" ] && ok "no login file is left" || bad "no login file is left"

echo "== log, usage, stop, restart"
control $U web logs ',"since":0' | grep -q "start worker process" && ok "log of the program" || bad "log of the program"
control $U web usage
check "stop" control $U web stop
refuse "stopped" active $web
refuse "a stop is not a failure" systemctl is-failed --quiet $web
refuse "not started at boot" systemctl is-enabled --quiet $web
check "start again" deploy $U 990001 web docker.io/nginxinc/nginx-unprivileged:alpine $P1 8080 101 '[{"folder":"tmp","path":"/tmp"}]' 0
check "restart" control $U web restart
check "answers after the restart" answers $P1

echo "== suspend, rename, backup of the home"
check "suspend" agent account.suspend "{$(who $U)}"
refuse "stopped by the suspend" active $web
low=$(awk -F: -v u=$U '$1==u{print $2; exit}' /etc/subuid)
ps -eo uid= | awk -v a="$low" '$1>=a && $1<a+65536' | grep -q . && bad "processes of the container's numbers are left" || ok "no process is left"
check "unsuspend" agent account.unsuspend "{$(who $U)}"
check "answers after the unsuspend" answers $P1
check "suspend for the rename" agent account.suspend "{$(who $U)}" # the panel does it too: a rename needs a locked home
check "rename" agent account.rename "{$(who $U),\"newUsername\":\"$N\"}"
check "the numbers moved" grep -q "^$N:$low:" /etc/subuid
refuse "the old name has no numbers" grep -q "^$U:" /etc/subuid
check "unsuspend after the rename" agent account.unsuspend "{$(who $N)}"
check "answers after the rename" answers $P1
check "hello answers after the rename" answers $P2

echo "== delete"
check "delete hello" control $N hello delete ',"image":"docker.io/traefik/whoami:latest","deleteData":true'
check "web still answers" answers $P1
check "delete web with its data" control $N web delete ',"image":"docker.io/nginxinc/nginx-unprivileged:alpine","deleteData":true'
[ ! -e "$BASE/$N/containers/web" ] && ok "the data folder is gone" || bad "the data folder is gone"

echo "== SELinux denials by program, before and after"
after=$(denials)
[ "$before" = "$after" ] && ok "no new denial" || { bad "new denials"; diff <(echo "$before") <(echo "$after"); }
echo "By hand: move the account to /home2, a domain on every web stack, a restore, a reboot, the quota."
exit $failed

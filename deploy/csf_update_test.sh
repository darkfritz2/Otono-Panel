#!/bin/bash
# Tests a CSF update and the CSF page on a server that has CSF, without changing it: the files are
# an in-memory copy (overlay) and the rules load in a network namespace of their own.
#   bash deploy/csf_update_test.sh <agent test binary> <csf-firewall-vX.tgz>
set -eu
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
bin=$(realpath "$1"); tgz=$(realpath "$2")
live() { sha256sum /etc/csf/csf.conf /etc/csf/version.txt /usr/sbin/csf /etc/otono/firewall; iptables-save | grep -c . ; }
before=$(live)
export bin tgz
unshare --mount --net --pid --fork --propagation private bash -eu <<'INNER'
mount -t tmpfs tmpfs /mnt
for d in etc usr var; do
  mkdir -p /mnt/$d/up /mnt/$d/work
  mount -t overlay overlay -o lowerdir=/$d,upperdir=/mnt/$d/up,workdir=/mnt/$d/work /$d
done
mount -t proc proc /proc
mount -t tmpfs tmpfs /run
ip link set lo up
ip link add eth0 type dummy
ip addr add 192.0.2.10/24 dev eth0
ip link set eth0 up
ip route add default via 192.0.2.1
# No service may start in here. csf itself runs for "start csf".
cat >/mnt/systemctl <<'S'
#!/bin/bash
[ "$1 ${2:-}" = "is-active firewalld" ] && exit 3
exit 0
S
chmod 755 /mnt/systemctl
mount --bind /mnt/systemctl /usr/bin/systemctl
echo csf > /etc/otono/firewall
rm -f /etc/csf/csf.disable # firewalld may be the one in use here
mkdir /mnt/release
tar -xzf "$tgz" -C /mnt/release --no-same-owner
cp "$bin" /mnt/agent.test
csf -ra >/mnt/first.log 2>&1 || tail -5 /mnt/first.log
cd /mnt
OTONO_CSF_TEST_DIR=/mnt/release/csf ./agent.test -test.run '^TestCSFReplace$' -test.v
INNER
[ "$before" = "$(live)" ] && echo "server unchanged" || { echo "THE SERVER CHANGED"; exit 1; }

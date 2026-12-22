#!/usr/bin/env bash
# Install or update Radicale (CalDAV/CardDAV for mailboxes) on the local node, over HTTPS.
# Run as root on AlmaLinux 10; email-suite.sh runs it. Safe to run again.
#
# Radicale serves TLS on :5232 itself with the server hostname's certificate
# (/etc/otono/ssl/_hostname.*, from Server > Hostname). It is not proxied by the web server:
# the panel keeps Apache's HTTP proxy modules off (account .htaccess files could use them).
# systemd hands the certificate to the service (LoadCredential), so the key stays root-only;
# the agent restarts Radicale when the certificate is renewed (hostCertInstall).
set -euo pipefail

if grep -qs '^OTONO_PANEL_ONLY=1' /etc/otono/v3.env; then
  echo "this server is for the panel only and has no mailboxes: run this on a server that has accounts" >&2
  exit 1
fi

CRT=/etc/otono/ssl/_hostname.crt
KEY=/etc/otono/ssl/_hostname.key
if [ ! -s "$CRT" ] || [ ! -s "$KEY" ]; then
  echo "Radicale not installed: get the server hostname's certificate first (Server > Hostname), then run $0 again" >&2
  exit 1
fi

python3 -m pip --version >/dev/null 2>&1 || dnf install -y python3-pip
# Fixed versions, the ones tested here: a run must not bring in whatever PyPI has that day.
# Raise them here, then test a calendar login and a shared calendar.
python3 -m pip install --break-system-packages \
  'radicale==3.9.3' 'bcrypt==5.1.0' 'passlib==1.9.6' 'vobject==0.9.12' 'defusedxml==0.7.1'

id radicale >/dev/null 2>&1 || useradd -r -s /sbin/nologin radicale
mkdir -p /etc/radicale /var/lib/radicale/collections
chmod 0750 /var/lib/radicale # calendars and contacts: not for local accounts
if [ ! -s /etc/radicale/users ]; then
  install -m 0640 -o root -g radicale /dev/null /etc/radicale/users
fi
# IPv4 and IPv6: Radicale opens one socket per address (IPV6_V6ONLY) and only warns when
# one fails, so a host with IPv6 off still starts. firewall-cmd's port covers both families
# (the panel's switch to CSF copies it into TCP_IN and TCP6_IN).
# htpasswd_encryption autodetect: the agent mirrors each mailbox's own SHA-crypt hash
# (radicale.go); older bcrypt lines keep working.
cat > /etc/radicale/config <<'EOF'
[server]
hosts = 0.0.0.0:5232, [::]:5232
ssl = True
certificate = /run/credentials/radicale.service/crt
key = /run/credentials/radicale.service/key
[auth]
type = htpasswd
htpasswd_filename = /etc/radicale/users
htpasswd_encryption = autodetect
[storage]
filesystem_folder = /var/lib/radicale/collections
[rights]
type = owner_only
EOF
# Shared calendars (cmd/otono-agent/radicale_share.go writes the share files and has the same
# section): only with a Radicale that has this kind of sharing, others refuse the section.
if python3 -c 'from radicale.sharing import files; raise SystemExit(files.DB_VERSION != "1")' 2>/dev/null; then
  install -d -m 0750 -o root -g radicale /etc/radicale/shares /etc/radicale/shares/map /etc/radicale/shares/token
  cat >> /etc/radicale/config <<'EOF'
[sharing]
type = files
database_path = /etc/radicale/shares
collection_by_map = true
collection_by_token = false
permit_create_map = false
permit_create_token = false
EOF
fi
chown -R radicale:radicale /var/lib/radicale
cat > /etc/systemd/system/radicale.service <<EOF
[Unit]
Description=Radicale CalDAV/CardDAV (HTTPS)
After=network.target
[Service]
User=radicale
Group=radicale
LoadCredential=crt:$CRT
LoadCredential=key:$KEY
ExecStart=/usr/local/bin/radicale --config /etc/radicale/config
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/radicale
UMask=0077
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable radicale
systemctl restart radicale
# Without "--reload": that drops rules somebody added by hand for now.
if systemctl is-active --quiet firewalld; then
  firewall-cmd --add-port=5232/tcp >/dev/null && firewall-cmd --permanent --add-port=5232/tcp >/dev/null
else
  echo "firewalld does not run: let TCP port 5232 (calendars) in yourself; with CSF: TCP_IN on the CSF page" >&2
fi

# Port 5232 takes mailbox passwords from the internet: fail2ban (Firewall page) bans an
# address after repeated failed logins. The pattern is anchored at the start of Radicale's
# journal line, so a login name that contains the same text cannot get another address
# banned. fail2ban's systemd backend puts "host radicale[pid]: " before the message, so the
# anchor goes through common.conf's __prefix_line; a bare "^[" never matched. CSF's lfd does
# not read it.
mkdir -p /etc/fail2ban/filter.d /etc/fail2ban/jail.d
cat > /etc/fail2ban/filter.d/otono-radicale.conf <<'EOF'
# Written by deploy/radicale.sh; changes here are overwritten.
[INCLUDES]
before = common.conf

[Definition]
_daemon = radicale
failregex = ^%(__prefix_line)s(?:\[[^\]]*\] ){1,2}\[WARNING\] Failed login attempt from <ADDR>(?::| \()
datepattern = {NONE}
EOF
cat > /etc/fail2ban/jail.d/otono-radicale.conf <<'EOF'
# Written by deploy/radicale.sh; changes here are overwritten.
[otono-radicale]
enabled = true
backend = systemd
journalmatch = _SYSTEMD_UNIT=radicale.service
filter = otono-radicale
port = 5232
EOF
if systemctl is-active --quiet fail2ban; then
  fail2ban-client reload || echo "fail2ban did not take the Radicale jail: check fail2ban-client -t" >&2
fi

sleep 2
if ! systemctl is-active --quiet radicale; then
  echo "Radicale did not stay up: journalctl -u radicale" >&2
  exit 1
fi
# Mailboxes made before Radicale (or imported earlier) log in with their own password: the
# agent copies their hashes into /etc/radicale/users (agent op radicale.sync).
if [ -S /run/otono/agent.sock ]; then
  python3 - <<'EOF' || echo "Existing mailboxes not added to Radicale: run this script again once the panel runs" >&2
import json, socket
s = socket.socket(socket.AF_UNIX)
s.settimeout(120)
s.connect("/run/otono/agent.sock")
s.sendall(b'{"op":"radicale.sync","payload":{}}\n')
reply = json.loads(s.makefile().readline())
if not reply.get("ok"):
    raise SystemExit(reply.get("error"))
r = reply["result"]
print("Radicale logins from mailboxes: %d" % r["synced"])
print("Need a new password for calendars: %s" % (", ".join(r["needNewPassword"]) or "none"))
print("Suspended, left as they were: %s" % (", ".join(r["suspended"]) or "none"))
EOF
fi
echo "Radicale ready: https://$(hostname):5232/"

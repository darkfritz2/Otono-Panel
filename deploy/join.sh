#!/usr/bin/env bash
# Makes this server a node of an Otono Panel on another machine. The panel shows the whole
# command under Servers > Add server; nothing has to be typed or copied besides it:
#
#   curl ... https://<panel>:2087/join/join.sh | bash -s -- <panel URL> <pin> <token>
#
# What it does, each step reported to the panel so the administrator sees it there:
#   1. checks that this server can be a node,
#   2. fetches the installer and the agent program from the panel,
#   3. installs web, PHP, mail, DNS, MariaDB and the agent (deploy/install.sh, node mode); for a
#      server that only answers DNS, the name server and the agent,
#   4. makes this server's key here and has the panel sign a certificate for it,
#   5. lets the panel, and nobody else, reach the agent port, and waits for the panel to say
#      that it reaches this server.
# It can be run again: a run that stopped half way goes on, also after the certificate was
# issued. A new command from the panel is needed after an hour.
set -Eeuo pipefail

# All of it in one function, called on the last line: a download that broke off half way
# runs nothing.
main() {
PANEL="${1:-}" PIN="${2:-}" TOKEN="${3:-}"
say() { printf '\033[1;36m[otono]\033[0m %s\n' "$*"; }
[[ "$PANEL" =~ ^https://[][A-Za-z0-9.:-]+$ && "$PIN" =~ ^sha256//[A-Za-z0-9+/=]{44}$ && "$TOKEN" =~ ^[0-9a-f]{64}$ ]] || {
  echo "This is not the whole command. Copy it again from the panel: Servers > Add server." >&2
  exit 1
}
[[ $EUID -eq 0 ]] || { echo "Run this as root (sign in as root, or put 'sudo -i' first)." >&2; exit 1; }

WORK="$(mktemp -d /root/otono-join.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
# The token and the pin go to curl in a file only root reads, not on its command line, where
# every user of this server could read them.
# shortcut: the pasted command itself shows the token to local users while it runs; a new
# server has none, and the token signs one certificate and ends after an hour.
(
  umask 077
  # -k (insecure) with a pin: the panel's certificate is often self-signed, and the pin is
  # the stronger check: curl ends the connection unless the panel holds exactly that key.
  printf 'silent\nshow-error\nfail-with-body\ninsecure\npinnedpubkey = "%s"\nheader = "Authorization: Bearer %s"\nconnect-timeout = 20\n' "$PIN" "$TOKEN" > "$WORK/curl"
)
panel() { curl -K "$WORK/curl" "$@"; }
# JSON without jq, which is only there after the installer ran: the step texts are our own.
step() {
  say "$1"
  panel -m 20 -H 'Content-Type: application/json' -d "{\"step\":\"${1//[\"\\]/}\"}" "$PANEL/join/progress" >/dev/null 2>&1 || true
}
stop() {
  step "Stopped: $1"
  printf '\n\033[1;31m[otono] %s\033[0m\n' "$1" >&2
  [[ -z "${2:-}" ]] || echo "        $2" >&2
  exit 1
}
trap 'stop "a step failed (line $LINENO)" "The lines above say why. When it is fixed, run the same command again."' ERR

# --- 1. can this server be a node? ---
if ! panel -m 20 "$PANEL/join/status" >/dev/null 2>"$WORK/err"; then
  cat "$WORK/err" >&2
  echo >&2
  echo "The panel did not accept this command: it is older than an hour, or a newer command was made." >&2
  echo "In the panel, press New command on this server's card (or Add server) and use that command." >&2
  exit 1
fi
step "Checking this server"
[[ -d /run/systemd/system ]] || stop "this server does not run systemd" "A node needs a full server or virtual machine, not a container."
[[ ! -f /etc/otono/v3.env ]] || stop "this server runs an Otono Panel of its own" "A panel cannot join another panel. Use a new, empty server."
[[ ! -d /usr/local/cpanel && ! -d /usr/local/psa && ! -d /usr/local/directadmin ]] ||
  stop "this server runs another control panel" "Use a new, empty server: the installer would change its web and mail setup."
# The panel's system version, read without jq (which the installer brings).
panel_os="$(panel -m 20 "$PANEL/join/status" 2>/dev/null | grep -o '"os":"[0-9]*"' | tr -dc 0-9 || true)"
my_os="$(sed -n 's/^VERSION_ID="\{0,1\}\([0-9]*\).*/\1/p' /etc/os-release 2>/dev/null)"
grep -qE '^(ID|ID_LIKE)=.*(rhel|almalinux|rocky)' /etc/os-release 2>/dev/null ||
  stop "this is not AlmaLinux" "Install AlmaLinux ${panel_os:-10} on this server, the same system as the panel's, and run the command again."
[[ -z "$panel_os" || "$my_os" == "$panel_os" ]] ||
  stop "this server runs version ${my_os:-?} of its system, the panel version ${panel_os}" "Install AlmaLinux ${panel_os} on this server, the same as the panel's, and run the command again."
# What the panel wants this server for: "dns" is a name server without accounts.
role="$(panel -m 20 "$PANEL/join/status" 2>/dev/null | grep -o '"role":"[a-z]*"' | cut -d'"' -f4 || true)"
[[ -n "$role" ]] || stop "the panel did not say what this server is for" "Run the command again."
if [[ -f /etc/otono/role ]]; then # an earlier run or join
  if [[ "$role" == dns && ! -f /etc/otono/dns-only ]]; then
    stop "this server was installed for accounts, not for DNS only" "Use a new, empty server, or choose a server for accounts under Add server."
  elif [[ "$role" != dns && -f /etc/otono/dns-only ]]; then
    stop "this server was installed for DNS only" "Use a new, empty server, or choose DNS only under Add server."
  fi
fi
free_mb="$(df -Pm / | awk 'NR==2 {print $4}')"
[[ "${free_mb:-0}" -ge 5000 ]] || stop "less than 5 GB is free on /" "Give this server a larger disk."
for tool in tar gzip openssl; do
  command -v "$tool" >/dev/null 2>&1 || dnf install -y "$tool" >/dev/null || stop "cannot install $tool" "Check this server's internet access and its package sources (dnf)."
done

# --- 2. the installer and the agent, from the panel ---
step "Fetching the installer from the panel"
panel -m 600 -o "$WORK/bundle.tar.gz" "$PANEL/join/bundle" || stop "the panel did not send the installer" "Check that the panel is reachable from this server on its port."
mkdir "$WORK/src"
tar -xzf "$WORK/bundle.tar.gz" -C "$WORK/src" --no-same-owner
[[ -f "$WORK/src/deploy/install.sh" && -f "$WORK/src/bin/otono-agent" ]] || stop "the installer from the panel is incomplete" "Run the command again."

# --- 3. install ---
if [[ "$role" == dns ]]; then
  step "Installing the name server and the agent (a minute or two)"
else
  step "Installing web, PHP, mail, DNS, MariaDB and the agent (a few minutes)"
fi
OTONO_NODE=1 OTONO_DNS_ONLY="$([[ "$role" == dns ]] && echo 1 || echo 0)" bash "$WORK/src/deploy/install.sh" || stop "the installer stopped" "The lines above say why. When it is fixed, run the same command again."

# --- 4. this server's key and certificate ---
TLS=/etc/otono/agent-tls
install -d -o root -g otono -m 0750 "$TLS"
# The key on disk belongs to the certificate, and the certificate to the CA next to it.
have_certificate() {
  [[ -s "$TLS/server.key" && -s "$TLS/server.crt" && -s "$TLS/ca.crt" && -s "$TLS/panel-addresses" ]] &&
    openssl verify -CAfile "$TLS/ca.crt" "$TLS/server.crt" >/dev/null 2>&1 &&
    [[ "$(openssl x509 -pubkey -noout -in "$TLS/server.crt")" == "$(openssl pkey -pubout -in "$TLS/server.key" 2>/dev/null)" ]]
}
# A second run of the same command: the panel signed this command's request already and
# would not sign another, so go on with what the first run got.
# The certificate on disk must be the one this command got, not one of an earlier join.
issued="$(panel -m 20 "$PANEL/join/status" | jq -r '.fingerprint // empty')"
mine=""
! have_certificate || mine="sha256:$(openssl x509 -noout -fingerprint -sha256 -in "$TLS/server.crt" | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f')"
if [[ -n "$issued" && "$issued" == "$mine" ]]; then
  step "This server has its certificate already"
else
  step "Asking the panel for this server's certificate"
  # The key is made here and never leaves this server; the panel gets a request to sign.
  ( umask 077; openssl ecparam -name prime256v1 -genkey -noout -out "$WORK/server.key" )
  NAME="$(hostname -f 2>/dev/null || hostname)"
  openssl req -new -key "$WORK/server.key" -subj "/CN=otono-agent" -out "$WORK/server.csr"
  # The address in its own network, for a server that shares its public one with another; and the
  # certificate of an earlier join, which tells this machine from another one behind the same router.
  OWN="$(ip -o route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([^ ]*\).*/\1/p' || true)"
  left="$mine" # also from a set that is not complete
  [[ -n "$left" || ! -s "$TLS/server.crt" ]] || left="sha256:$(openssl x509 -noout -fingerprint -sha256 -in "$TLS/server.crt" 2>/dev/null | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f' || true)"
  jq -n --rawfile csr "$WORK/server.csr" --arg hostname "$NAME" --arg address "$OWN" --arg certificate "$left" \
    '{csr: $csr, hostname: $hostname, address: $address, certificate: $certificate}' > "$WORK/request.json"
  panel -m 60 -H 'Content-Type: application/json' -d @"$WORK/request.json" -o "$WORK/answer.json" "$PANEL/join/csr" || {
    why="$(jq -r '.error.message // empty' "$WORK/answer.json" 2>/dev/null || true)"
    stop "the panel did not issue a certificate" "${why:-In the panel, press New command on the card of this server and use that command.}"
  }
  jq -er .caCert "$WORK/answer.json" > "$WORK/ca.crt"
  jq -er .serverCert "$WORK/answer.json" > "$WORK/server.crt"
  # The answer must be a certificate for the key made above, signed by the CA that came with it.
  openssl verify -CAfile "$WORK/ca.crt" "$WORK/server.crt" >/dev/null
  [[ "$(openssl x509 -pubkey -noout -in "$WORK/server.crt")" == "$(openssl pkey -pubout -in "$WORK/server.key")" ]] ||
    stop "the certificate from the panel is not for this server's key" "Run the command again."
  install -o root -g root -m 0600 "$WORK/server.key" "$TLS/server.key.new"
  install -o root -g otono -m 0644 "$WORK/server.crt" "$TLS/server.crt.new"
  install -o root -g otono -m 0644 "$WORK/ca.crt" "$TLS/ca.crt.new"
  jq -r '.panelAddresses[]?' "$WORK/answer.json" > "$TLS/panel-addresses.new"
  # The key last: with it in place the set is complete (have_certificate).
  for f in panel-addresses ca.crt server.crt server.key; do mv -f "$TLS/$f.new" "$TLS/$f"; done
  # Only this panel's CA may speak to the agent: keys of an earlier installation are of no use.
  rm -f "$TLS/ca.key" "$TLS/client.crt" "$TLS/client.key"
fi

# --- 5. the agent port, for the panel only ---
step "Opening the agent port to the panel"
mapfile -t FROM < "$TLS/panel-addresses"
[[ ${#FROM[@]} -gt 0 ]] || stop "the panel did not say which address it comes from" "Run the command again."
for src in "${FROM[@]}"; do
  [[ "$src" =~ ^[0-9a-fA-F:.]+$ ]] || continue
  family=ipv4
  [[ "$src" == *:* ]] && family=ipv6
  rule="rule family=${family} source address=${src} port port=7443 protocol=tcp accept"
  firewall-cmd --add-rich-rule="$rule" >/dev/null
  firewall-cmd --permanent --add-rich-rule="$rule" >/dev/null
done
systemctl restart otono-agent

step "Waiting for the panel to reach this server"
problem=""
for _ in $(seq 1 30); do
  sleep 4
  panel -m 30 -o "$WORK/status.json" "$PANEL/join/status" || continue
  if [[ "$(jq -r .status "$WORK/status.json")" == online ]]; then
    trap - ERR
    echo
    say "Done. This server is now a node of ${PANEL}."
    if [[ "$role" == dns ]]; then
      say "Go back to the panel: it is listed under Servers, and copies the DNS zones of all accounts."
    else
      say "Go back to the panel: it is listed under Servers, and new accounts can be placed on it."
    fi
    exit 0
  fi
  problem="$(jq -r '.problem // empty' "$WORK/status.json")"
done
stop "the panel cannot reach this server on port 7443" "A firewall between the two servers (the provider's, a security group) must let the panel reach TCP port 7443 here; a router in front of this server must forward a port to it (Add server, Behind a router). Then press Test on the Servers page. ${problem}"
}
main "$@"

#!/usr/bin/env bash
# Install the optional email suite on the local node.
# Run as root on AlmaLinux 10. Safe to run again: the webmail settings, its database and the
# passwords in them stay; what is missing is added.
set -euo pipefail

if grep -qs '^OTONO_PANEL_ONLY=1' /etc/otono/v3.env; then
  echo "this server is for the panel only and has no mailboxes: run this on a server that has accounts" >&2
  exit 1
fi

# Only what is missing: "dnf install" of a package that is there updates it.
for pkg in roundcubemail python3-pip; do
  rpm -q "$pkg" >/dev/null 2>&1 || dnf install -y "$pkg"
done

CONF=/etc/roundcubemail/config.inc.php
if [ -e "$CONF" ]; then
  # An earlier run wrote it, and people may be signed in with its key: keep both secrets.
  DBPASS="$(sed -n "s#^\$config\['db_dsnw'\] = 'mysql://roundcube:\([A-Za-z0-9]\{1,\}\)@localhost/roundcube';.*#\1#p" "$CONF" | head -n 1)"
  [ -n "$DBPASS" ] || { echo "$CONF has a database line this script did not write; nothing was changed" >&2; exit 1; }
else
  DBPASS="$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | cut -c 1-28)"
  DES="$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | cut -c 1-24)"
  # Written before the database gets the password: a run that stops after this goes on with it.
  (
    umask 077
    cat > "$CONF.new" <<EOF
<?php
\$config['db_dsnw'] = 'mysql://roundcube:${DBPASS}@localhost/roundcube';
\$config['imap_host'] = '127.0.0.1:143';
\$config['smtp_host'] = 'tls://127.0.0.1:25';
// STARTTLS on the loopback (SMTP checks can require TLS before passwords); the certificate
// names the server, not 127.0.0.1.
\$config['smtp_conn_options'] = ['ssl' => ['verify_peer' => false, 'verify_peer_name' => false]];
\$config['smtp_user'] = '%u';
\$config['smtp_pass'] = '%p';
\$config['des_key'] = '${DES}';
\$config['plugins'] = ['archive','zipdownload','markasjunk'];
\$config['enable_installer'] = false;
\$config['log_driver'] = 'file';
\$config['log_dir'] = '/var/log/roundcubemail/';
\$config['temp_dir'] = '/var/lib/roundcubemail/temp/';
\$config['upload_dir'] = '/var/lib/roundcubemail/upload/';
EOF
  )
  chown root:apache "$CONF.new"
  chmod 640 "$CONF.new"
  mv -f "$CONF.new" "$CONF"
fi

mysql -uroot <<SQL
CREATE DATABASE IF NOT EXISTS roundcube CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'roundcube'@'localhost' IDENTIFIED BY '${DBPASS}';
ALTER USER 'roundcube'@'localhost' IDENTIFIED BY '${DBPASS}';
GRANT ALL PRIVILEGES ON roundcube.* TO 'roundcube'@'localhost';
FLUSH PRIVILEGES;
SQL
# The last line of the schema file writes the version. Tables without it are an import that stopped
# half way, or somebody's own webmail: this script never drops them.
ask() { mysql -uroot -N -B -e "$1"; }
tables="$(ask "SELECT table_name FROM information_schema.tables WHERE table_schema='roundcube'")"
version=""
if grep -qx system <<<"$tables"; then version="$(ask "SELECT value FROM roundcube.\`system\` WHERE name='roundcube-version'")"; fi
if [ -z "$version" ]; then
  if [ -n "$tables" ]; then
    echo "the database roundcube has tables but no Roundcube version. If an earlier run stopped half way and nobody uses it, drop it (mysql -e 'DROP DATABASE roundcube') and run this again" >&2
    exit 1
  fi
  mysql -uroot roundcube < /usr/share/roundcubemail/SQL/mysql.initial.sql
fi

mkdir -p /var/log/roundcubemail /var/lib/roundcubemail/{temp,upload}
chown -R apache:apache /var/log/roundcubemail /var/lib/roundcubemail

# The agent serves webmail on :2090 for every web stack (00-otono-stack.conf: Apache's,
# or NGINX's default server in front of Apache's catch-all). Its port needs the label.
semanage port -a -t http_port_t -p tcp 2090 2>/dev/null || true
# Now and for good, without "--reload": that drops rules somebody added by hand for now.
if systemctl is-active --quiet firewalld; then
  firewall-cmd --add-port=2090/tcp >/dev/null && firewall-cmd --permanent --add-port=2090/tcp >/dev/null
else
  echo "firewalld does not run: let TCP port 2090 (webmail) in yourself; with CSF: TCP_IN on the CSF page" >&2
fi

# Calendars and contacts over HTTPS (needs the hostname certificate; run it again later if not).
DAV="CalDAV/CardDAV https://$(hostname):5232/"
bash "$(dirname "$0")/radicale.sh" || { DAV="CalDAV/CardDAV not installed (see above)"; echo "Radicale skipped: see the message above" >&2; }

# The agent checks the 2090 label once at start: restarting it renders the webmail host
# (Apache's, or NGINX's default server) now that the port is labelled.
# Not during a web stack switch: a restart rolls the switch back.
if [ "${OTONO_FROM_AGENT:-}" = 1 ]; then
  : # the agent runs this script and does that itself (webmail_install.go)
elif [ -e /var/lib/otono/webstack/in-progress ]; then
  echo "a web stack switch is running: restart otono-agent after it for webmail on :2090" >&2
else
  systemctl restart otono-agent || echo "restart otono-agent for webmail on :2090" >&2
fi
echo "email suite ready: webmail :2090/webmail/  ${DAV}"

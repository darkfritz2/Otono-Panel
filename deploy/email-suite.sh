#!/usr/bin/env bash
# Install the optional email suite on the local node.
# Run as root on AlmaLinux 10.
set -euo pipefail

dnf install -y roundcubemail python3-pip

DBPASS="$(openssl rand -base64 30 | tr -dc 'A-Za-z0-9' | head -c 28)"
mysql -uroot <<SQL
CREATE DATABASE IF NOT EXISTS roundcube CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER IF NOT EXISTS 'roundcube'@'localhost' IDENTIFIED BY '${DBPASS}';
ALTER USER 'roundcube'@'localhost' IDENTIFIED BY '${DBPASS}';
GRANT ALL PRIVILEGES ON roundcube.* TO 'roundcube'@'localhost';
FLUSH PRIVILEGES;
SQL
mysql -uroot roundcube < /usr/share/roundcubemail/SQL/mysql.initial.sql

mkdir -p /var/log/roundcubemail /var/lib/roundcubemail/{temp,upload}
chown -R apache:apache /var/log/roundcubemail /var/lib/roundcubemail
DES="$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | head -c 24)"
cat > /etc/roundcubemail/config.inc.php <<EOF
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
chown root:apache /etc/roundcubemail/config.inc.php
chmod 640 /etc/roundcubemail/config.inc.php

# The agent serves webmail on :2090 for every web stack (00-otono-stack.conf: Apache's,
# or NGINX's default server in front of Apache's catch-all). Its port needs the label.
semanage port -a -t http_port_t -p tcp 2090 2>/dev/null || true
firewall-cmd --add-port=2090/tcp --permanent 2>/dev/null || true
firewall-cmd --reload 2>/dev/null || true

# Calendars and contacts over HTTPS (needs the hostname certificate; run it again later if not).
DAV="CalDAV/CardDAV https://$(hostname):5232/"
bash "$(dirname "$0")/radicale.sh" || { DAV="CalDAV/CardDAV not installed (see above)"; echo "Radicale skipped: see the message above" >&2; }

# The agent checks the 2090 label once at start: restarting it renders the webmail host
# (Apache's, or NGINX's default server) now that the port is labelled.
# Not during a web stack switch: a restart rolls the switch back.
if [ -e /var/lib/otono/webstack/in-progress ]; then
  echo "a web stack switch is running: restart otono-agent after it for webmail on :2090" >&2
else
  systemctl restart otono-agent || echo "restart otono-agent for webmail on :2090" >&2
fi
echo "email suite ready: webmail :2090/webmail/  ${DAV}"

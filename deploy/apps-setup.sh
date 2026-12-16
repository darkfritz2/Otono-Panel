#!/usr/bin/env bash
# Install app hosting prerequisites on AlmaLinux 10.
set -euo pipefail
dnf install -y nodejs python3
if [ ! -x /usr/local/bin/wp ]; then
  curl -fsSL -o /usr/local/bin/wp https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar
  chmod 0755 /usr/local/bin/wp
fi
/usr/local/bin/wp --info | head -3
echo "app hosting ready: node $(node --version), $(python3 --version), wp-cli installed"

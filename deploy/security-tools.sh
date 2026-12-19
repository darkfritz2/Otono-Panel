#!/usr/bin/env bash
# Install ModSecurity and ClamAV support for Otono Panel.
set -euo pipefail
dnf install -y mod_security clamav
install -m 0644 "$(dirname "$0")/otono-waf.conf" /etc/httpd/modsecurity.d/local_rules/otono-waf.conf
# A rule file Apache refuses must not stay: the next restart would take every site down.
httpd -t || { rm -f /etc/httpd/modsecurity.d/local_rules/otono-waf.conf; exit 1; }
systemctl reload httpd
echo "WAF rules installed; per-account engine is managed by the panel."
echo "ClamAV: $(clamscan --version)"

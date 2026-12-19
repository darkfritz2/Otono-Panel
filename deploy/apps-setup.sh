#!/usr/bin/env bash
# Install app hosting prerequisites on AlmaLinux 10.
# WP-CLI is not installed here: the agent downloads a pinned release and checks its SHA-256
# (cmd/otono-agent/wordpress.go) the first time WordPress is used.
set -euo pipefail
dnf install -y nodejs python3
echo "app hosting ready: node $(node --version), $(python3 --version)"

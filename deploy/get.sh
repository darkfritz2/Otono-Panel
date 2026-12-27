#!/usr/bin/env bash
# Installs Otono Panel from its newest release on GitHub, on a fresh AlmaLinux 10 server, as root:
#
#   curl -fsSL https://raw.githubusercontent.com/darkfritz2/Otono-Panel/main/deploy/get.sh | bash
#
# Options of install.sh go after "-s --":  ... | bash -s -- --all --hostname=panel.example.com
# It fetches the source of that release and starts its install.sh, which checks the signature of the
# programs before it installs them (release-verify.sh). The source itself (install.sh, the unit files)
# is not signed: it is as trustworthy as this script, which comes from the same repository.
set -euo pipefail

# In a function, so that a download that breaks off half way runs nothing.
main() {
  local repo="https://github.com/${OTONO_REPO:-darkfritz2/Otono-Panel}" latest version dir
  die() { printf '[otono] error: %s\n' "$*" >&2; exit 1; }
  [[ $EUID -eq 0 ]] || die "run it as root: ... | sudo bash"
  if ! command -v tar >/dev/null || ! command -v gzip >/dev/null; then
    dnf -y -q install tar gzip </dev/null
  fi
  latest="$(curl -fsSL --proto =https --retry 3 "$repo/releases/latest/download/latest.json")" ||
    die "cannot read the newest release at $repo"
  version="$(sed -n 's/^ *"version": *"\([0-9]\{1,4\}\.[0-9]\{1,4\}\.[0-9]\{1,4\}\)".*/\1/p' <<<"$latest" | head -n 1)"
  [[ -n "$version" ]] || die "the newest release at $repo names no version"
  dir="$(mktemp -d /root/otono-get.XXXXXX)"
  trap "rm -rf '$dir'" EXIT
  echo "[otono] downloading Otono Panel $version"
  curl -fsSL --proto =https --retry 3 -o "$dir/source.tar.gz" "$repo/archive/refs/tags/v$version.tar.gz" ||
    die "cannot download the source of version $version"
  mkdir "$dir/source"
  tar -xzf "$dir/source.tar.gz" -C "$dir/source" --strip-components=1 --no-same-owner
  # This version's programs, not "latest": a release that comes out meanwhile would not match. Without
  # stdin, which is this script when it comes through a pipe.
  OTONO_RELEASE_URL="$repo/releases/download/v$version" bash "$dir/source/deploy/install.sh" "$@" </dev/null
}
# In one block, read whole before it runs: cut off after "main", the options would be lost.
{ main "$@"; exit; }

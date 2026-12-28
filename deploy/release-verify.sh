#!/usr/bin/env bash
set -euo pipefail
# Verifies a signed Otono release bundle (made by `otono-release sign`) and unpacks its
# binaries. The same checks as the panel's self-update (internal/selfupdate): Ed25519
# signature of latest.json against the release key, expiry, tarball hash, and each file's
# name, size and hash.
#
# Usage: deploy/release-verify.sh <folder or https URL> <output folder>

SRC="${1:?release folder or URL}"
OUT="${2:?output folder}"
# The release public key. It must equal selfupdate.PublicKey; release-check.sh compares them.
PUBLIC_KEY="puOOLzRGPVrGYEh/+MOpiO2XdlCBLcUWfmZfLT/Xbas="

die() { printf '[otono] release: %s\n' "$*" >&2; exit 1; }
command -v openssl >/dev/null && command -v jq >/dev/null && command -v sha256sum >/dev/null || die "needs openssl, jq and sha256sum"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

fetch() { # fetch NAME: copy or download one bundle file into $WORK
  [[ "$1" =~ ^[A-Za-z0-9._-]+$ ]] || die "bad file name $1"
  if [[ "$SRC" == https://* ]]; then
    # A release on GitHub answers with a redirect.
    curl -fsSL --proto =https --max-filesize 314572800 -o "$WORK/$1" "${SRC%/}/$1" || die "cannot download $1"
  elif [[ "$SRC" == http://* ]]; then
    die "use an https:// release URL"
  else
    cp "$SRC/$1" "$WORK/$1" || die "missing $1 in $SRC"
  fi
}

fetch latest.json
fetch latest.json.sig

# Ed25519 public key as SubjectPublicKeyInfo: fixed DER prefix + the 32 key bytes.
{ printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'; printf '%s' "$PUBLIC_KEY" | base64 -d; } > "$WORK/pub.der"
openssl pkey -pubin -inform DER -in "$WORK/pub.der" -out "$WORK/pub.pem" 2>/dev/null || die "bad public key"
tr -d '\r\n ' < "$WORK/latest.json.sig" | base64 -d > "$WORK/sig.bin" || die "signature is not base64"
openssl pkeyutl -verify -pubin -inkey "$WORK/pub.pem" -rawin -in "$WORK/latest.json" -sigfile "$WORK/sig.bin" >/dev/null 2>&1 ||
  die "signature does not match the release key"

M="$WORK/latest.json"
version="$(jq -r .version "$M")"
[[ "$version" =~ ^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$ ]] || die "bad version"
expires="$(jq -r .expires "$M")"
exp_s="$(date -d "$expires" +%s 2>/dev/null)" || die "bad expiry"
(( exp_s > $(date +%s) )) || die "manifest expired on $expires; ask the release manager for a fresh signature"
tarball="$(jq -r .tarball "$M")"
[[ "$tarball" =~ ^[A-Za-z0-9._-]{1,100}\.tar\.gz$ && "$tarball" != *..* ]] || die "bad tarball name"
fetch "$tarball"
[[ "$(sha256sum "$WORK/$tarball" | awk '{print $1}')" == "$(jq -r .tarballSha256 "$M")" ]] || die "tarball hash mismatch"

mkdir -p "$WORK/x"
tar -xzf "$WORK/$tarball" -C "$WORK/x" --no-same-owner --no-same-permissions
mkdir -p "$OUT"
seen=""
while IFS=$'\t' read -r name sha size; do
  case "$name" in otonod | otono-agent | otono-mailfilter) ;; *) die "unexpected file $name" ;; esac
  f="$WORK/x/$name"
  [[ -f "$f" && ! -L "$f" ]] || die "$name missing from tarball"
  [[ "$(stat -c %s "$f")" == "$size" ]] || die "$name size mismatch"
  [[ "$(sha256sum "$f" | awk '{print $1}')" == "$sha" ]] || die "$name hash mismatch"
  install -m 0755 "$f" "$OUT/$name"
  seen="$seen $name"
done < <(jq -r '.files[] | [.name, .sha256, (.size|tostring)] | @tsv' "$M")
[[ "$seen" == *" otonod"* && "$seen" == *" otono-agent"* ]] || die "bundle must contain otonod and otono-agent"
printf '%s\n' "$version" > "$OUT/version" # install.sh compares it with the running panel
echo "[otono] release $version verified:$seen"

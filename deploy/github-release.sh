#!/usr/bin/env bash
set -euo pipefail
# Publishes a signed release (the folder `otono-release sign` wrote) on GitHub, with git alone: it pushes
# the three files on a branch of their own, whose workflow makes the release v<version> from them and
# removes the branch. The tag v<version> must be on GitHub already.
#
# Usage: deploy/github-release.sh <folder> [remote URL]

DIR="$(cd "${1:?release folder}" && pwd)"
REMOTE="${2:-$(git remote get-url origin)}"
version="$(sed -n 's/^ *"version": *"\([0-9.]*\)".*/\1/p' "$DIR/latest.json" | head -n 1)"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "no version in $DIR/latest.json" >&2; exit 1; }
git ls-remote --exit-code "$REMOTE" "refs/tags/v$version" >/dev/null || { echo "push the tag v$version first" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
git init -q -b "release-files-$version" "$WORK"
mkdir -p "$WORK/.github/workflows"
cp "$DIR/latest.json" "$DIR/latest.json.sig" "$DIR/otono-$version-linux-amd64.tar.gz" "$WORK/"
# The signature covers the exact bytes: no line-end changes on Windows.
echo '* -text' > "$WORK/.gitattributes"
cat > "$WORK/.github/workflows/release.yml" <<'Y'
name: release
on:
  push:
    branches: ['release-files-*']
permissions:
  contents: write
jobs:
  release:
    runs-on: ubuntu-latest
    env:
      GH_TOKEN: '${{ github.token }}'
      GH_REPO: '${{ github.repository }}'
      BRANCH: '${{ github.ref_name }}'
    steps:
      - uses: actions/checkout@v7
      - name: Make the release, or replace its files (a signature renewed with "otono-release resign")
        run: |
          v="${BRANCH#release-files-}"
          files=(latest.json latest.json.sig "otono-$v-linux-amd64.tar.gz")
          if gh release view "v$v" >/dev/null 2>&1; then
            gh release upload "v$v" --clobber "${files[@]}"
          else
            printf '%s\n\n```\n%s\n```\n' "$(jq -r .notes latest.json)" \
              "curl -fsSL https://raw.githubusercontent.com/$GH_REPO/main/deploy/get.sh | bash" > notes.md
            gh release create "v$v" --verify-tag --latest --title "Otono Panel $v" --notes-file notes.md "${files[@]}"
          fi
      - name: Remove this branch, also after a failure, so the next try can push it again
        if: always()
        run: gh api -X DELETE "repos/$GH_REPO/git/refs/heads/$BRANCH"
Y
git -C "$WORK" add -A
git -C "$WORK" -c user.name=Otono -c user.email=noreply@anthropic.com commit -q -m "Release files $version"
# Forced: a branch left by a run that broke off has another history.
git -C "$WORK" push -q --force "$REMOTE" "HEAD:refs/heads/release-files-$version"
echo "pushed: the release appears at ${REMOTE%.git}/releases in about a minute"

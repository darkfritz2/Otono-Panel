#!/usr/bin/env bash
set -euo pipefail
# Local/CI release gate. Runs from the repository root.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "== go test =="
go test ./...

echo "== go vet =="
go vet ./...

echo "== gofmt =="
test -z "$(gofmt -l cmd internal)"

echo "== build =="
go build ./cmd/otonod
go build ./cmd/otono-agent
go build ./cmd/otono-mailfilter
go build ./cmd/otono-release

echo "== javascript =="
node --check internal/api/web/app.js
node --check internal/api/web/pages-extra.js
node --check internal/api/web/wordpress.js

echo "== shell =="
bash -n deploy/install.sh
bash -n deploy/agent-tls-init.sh
bash -n deploy/release-verify.sh

echo "== release key =="
# The installer's verifier carries its own copy of the key; it must match the binaries'.
key=$(sed -n 's/^const PublicKey = "\(.*\)"$/\1/p' internal/selfupdate/selfupdate.go)
grep -q "^PUBLIC_KEY=\"$key\"$" deploy/release-verify.sh

echo "== migrations =="
count=$(find internal/store/migrations -name '*.sql' | wc -l)
test "$count" -ge 30

echo "OK: release gate passed"

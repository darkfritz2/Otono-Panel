package main

// HTTP-01 challenges for a site's certificate. certbot's own --webroot mode creates, chowns
// and writes inside the document root as root and follows links: a tenant who plants one as
// .well-known would get a system folder handed over. So certbot runs in manual mode with the
// hooks below, which write the file as the account user. mail.<domain> is answered from
// acmeRoot, which only root can write. Scripts, not a mode of this binary: certbot keeps the
// hook path for renewals, and an older agent after a rollback would start as a second daemon.

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
)

const acmeHTTPAuthHook = "/usr/local/bin/otono-acme-http-auth"
const acmeHTTPCleanupHook = "/usr/local/bin/otono-acme-http-cleanup"

// acmeHTTPDir holds one file per domain for the hooks (user, then document root); root only.
const acmeHTTPDir = "/var/lib/otono-agent/acme-http"

// acmeHTTPHook is the script for dir (acmeHTTPDir) and mailRoot (acmeRoot): rootCmd runs for
// mail.<domain>, userCmd as the account. Both get the folder, the token and the validation.
func acmeHTTPHook(dir, mailRoot, command string) string {
	return `#!/bin/sh
set -eu
domain="${CERTBOT_DOMAIN:?}"
token="${CERTBOT_TOKEN:?}"
value="${CERTBOT_VALIDATION:-}"
case "$domain" in .*|*..*|*[!a-z0-9.-]*) echo "invalid domain" >&2; exit 1;; esac
case "$token" in *[!A-Za-z0-9_-]*) echo "invalid token" >&2; exit 1;; esac
case "$value" in *[!A-Za-z0-9_.-]*) echo "invalid validation" >&2; exit 1;; esac
command='umask 022; ` + command + `'
sub=/.well-known/acme-challenge
# www.<domain> is served by the site of <domain>, unless it has a note of its own.
note="$domain"
[ -f "` + dir + `/$note" ] || note="${domain#www.}"
if [ -f "` + dir + `/$note" ]; then
  { read -r user; read -r root; } <"` + dir + `/$note"
  # As the account: a link it planted reaches only what the account can write itself.
  exec runuser -u "$user" -- /bin/sh -c "$command" acme "$root$sub" "$token" "$value"
fi
case "$domain" in mail.*) exec /bin/sh -c "$command" acme "` + mailRoot + `$sub" "$token" "$value";; esac
echo "no document root noted for $domain" >&2
exit 1
`
}

// acmeHTTPArgs notes whose document root answers for domain, writes the hooks and returns
// certbot's arguments.
func acmeHTTPArgs(domain, root string) ([]string, error) {
	account, home, err := acmeHTTPAccount(root)
	if err != nil {
		return nil, err
	}
	if err := panelUserHome(account, home); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(acmeHTTPDir, 0700); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(acmeHTTPDir, domain), []byte(account+"\n"+root+"\n"), 0600); err != nil {
		return nil, err
	}
	if err := writeACMEHooks(map[string]string{
		acmeHTTPAuthHook:    acmeHTTPHook(acmeHTTPDir, acmeRoot, `mkdir -p -- "$1" && printf %s "$3" >"$1/$2"`),
		acmeHTTPCleanupHook: acmeHTTPHook(acmeHTTPDir, acmeRoot, `rm -f -- "$1/$2"`),
	}); err != nil {
		return nil, err
	}
	return []string{"certonly", "--manual", "--preferred-challenges", "http", "--manual-auth-hook", acmeHTTPAuthHook, "--manual-cleanup-hook", acmeHTTPCleanupHook, "-d", domain}, nil
}

// acmeHTTPAccount splits /home/<user>/<folder> (or /home2) into its account and home.
func acmeHTTPAccount(root string) (account, home string, err error) {
	parts := strings.Split(root, "/")
	if filepath.Clean(root) != root || len(parts) < 4 || parts[0] != "" || strings.ContainsAny(root, "\r\n") {
		return "", "", errors.New("invalid document root")
	}
	home, err = cleanManagedHome("/" + parts[1] + "/" + parts[2])
	if err != nil || !usernameRE.MatchString(parts[2]) {
		return "", "", errors.New("invalid document root")
	}
	return parts[2], home, nil
}

// writeACMEHooks installs certbot hook scripts, path to content.
func writeACMEHooks(scripts map[string]string) error {
	for path, script := range scripts {
		// Rewrite only on change: a running certbot may be reading the hook.
		if old, err := os.ReadFile(path); err == nil && string(old) == script {
			continue
		}
		if err := os.WriteFile(path+".tmp", []byte(script), 0755); err != nil {
			return err
		}
		if err := renameSynced(path+".tmp", path); err != nil {
			_ = os.Remove(path + ".tmp")
			return err
		}
	}
	return nil
}

// moveACMENotes points an account's notes at its new home, so certbot's own renewals find it.
func moveACMENotes(dir, account, from, to string) {
	notes, _ := filepath.Glob(filepath.Join(dir, "*"))
	for _, note := range notes {
		raw, err := os.ReadFile(note)
		if err != nil {
			continue
		}
		if rest, ok := strings.CutPrefix(string(raw), account+"\n"+from+"/"); ok {
			if err := writeFileAtomic(note, []byte(account+"\n"+to+"/"+rest), 0600); err != nil {
				log.Printf("certificate note %s: %v", note, err)
			}
		}
	}
}

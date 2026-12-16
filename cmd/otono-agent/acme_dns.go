package main

// DNS-01 challenges for certbot. For one issuance the zone gets a TSIG key that may
// change only its _acme-challenge TXT record. The certbot hooks use the key through
// nsupdate, and acmeDNSRevoke takes it away again.

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

const acmeAuthHook = "/usr/local/bin/otono-acme-dns-auth"
const acmeCleanupHook = "/usr/local/bin/otono-acme-dns-cleanup"

// acmeKeyDir holds one TSIG key per zone for the certbot hooks; root only.
const acmeKeyDir = "/var/lib/otono-agent/acme-dns"

// acmeKeyName names the TSIG key that may change only the _acme-challenge
// TXT records of domain. DDNS key names ("otono-" + domain with "_" for
// ".") have no dot, so the two never collide.
func acmeKeyName(domain string) string { return "otono-acme." + domain }

func acmeKeyPath(domain string) string { return filepath.Join(acmeKeyDir, domain+".key") }

func acmeKeyLine(domain string) string { return "key \"" + acmeKeyName(domain) + "\"" }

// zoneUpdateOptions is the dynamic-update clause of a zone line. The DDNS key
// may change the whole zone; the ACME key only the challenge TXT name. BIND
// refuses allow-update together with update-policy, so with an ACME key both
// grants go in one update-policy.
func zoneUpdateOptions(domain, ddnsKey string, acme bool) string {
	if !acme {
		if ddnsKey == "" {
			return ""
		}
		return fmt.Sprintf(" allow-update { key \"%s\"; };", ddnsKey)
	}
	grants := ""
	if ddnsKey != "" {
		grants = fmt.Sprintf(" grant %s zonesub ANY;", ddnsKey)
	}
	return fmt.Sprintf(" update-policy {%s grant %s name _acme-challenge.%s. TXT; };", grants, acmeKeyName(domain), domain)
}

var (
	zoneLineRE     = regexp.MustCompile(`^zone\s+"([^"]+)"\s*\{`)
	updateClauseRE = regexp.MustCompile(`\s*(allow-update|update-policy)\s*\{[^{}]*\};`)
	// A DDNS key reference: "otono-" plus a name without dots.
	ddnsKeyRefRE = regexp.MustCompile(`allow-update\s*\{[^{}]*key\s+"(otono-[^".]+)"|grant\s+(otono-[^\s.;]+)\s+zonesub`)
)

// rewriteZoneUpdate replaces the dynamic-update clause of a zone line, keeping
// its DDNS key grant and dropping any address grant such as 127.0.0.1.
func rewriteZoneUpdate(line, domain string, acme bool) string {
	ddnsKey := ""
	if m := ddnsKeyRefRE.FindStringSubmatch(line); m != nil {
		ddnsKey = m[1] + m[2]
	}
	body := updateClauseRE.ReplaceAllString(strings.TrimSpace(line), "")
	body = strings.TrimSpace(strings.TrimSuffix(body, "};"))
	return body + zoneUpdateOptions(domain, ddnsKey, acme) + " };"
}

// rewriteAcmeConf sets the ACME key of domain to keyLine (none when empty)
// and gives the zone line the matching update clause. Empty domain means
// every zone and every ACME key. Address grants are always dropped.
func rewriteAcmeConf(raw, domain, keyLine string) (string, bool) {
	var lines []string
	found := false
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || (strings.HasPrefix(t, `key "otono-acme.`) && (domain == "" || strings.HasPrefix(t, acmeKeyLine(domain)))) {
			continue
		}
		// Without a target, touch only lines with an update clause: a
		// hand-wrapped multi-line zone would not survive the rewrite.
		if m := zoneLineRE.FindStringSubmatch(t); m != nil && (strings.ToLower(m[1]) == domain || (domain == "" && updateClauseRE.MatchString(t))) {
			if keyLine != "" && !found {
				lines = append(lines, keyLine)
			} // define the key before the zone uses it
			found = true
			line = rewriteZoneUpdate(line, strings.ToLower(m[1]), keyLine != "")
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n") + "\n", found
}

// commitAcmeConf writes conf when it differs and reloads named. Caller holds zonesConfMu.
func commitAcmeConf(conf string, raw []byte) error {
	if conf == string(raw) {
		return nil
	}
	if err := commitZonesConf([]byte(conf), raw); err != nil {
		return err
	}
	if err := exec.Command("systemctl", "reload", "named").Run(); err != nil {
		return fmt.Errorf("reload named: %w", err)
	}
	return nil
}

// secureAcmeUpdates runs at agent start. It removes address grants such as the
// unauthenticated "allow-update { 127.0.0.1; }" of older agents, and ACME keys
// left by an issuance the agent did not finish.
func secureAcmeUpdates() {
	zonesConfMu.Lock()
	defer zonesConfMu.Unlock()
	raw, err := os.ReadFile(zonesConfPath)
	if err == nil {
		conf, _ := rewriteAcmeConf(string(raw), "", "")
		if err := commitAcmeConf(conf, raw); err != nil {
			log.Printf("SECURITY: could not remove dynamic-update address grants from %s: %v", zonesConfPath, err)
			return
		}
	}
	keys, _ := filepath.Glob(filepath.Join(acmeKeyDir, "*"))
	for _, key := range keys {
		_ = os.Remove(key)
	}
}

// acmeDNSRevoke ends the dynamic-update window of acmeDNSPrepare: the zone is
// static again, so panel edits of its master file take effect.
func acmeDNSRevoke(domain string) {
	zonesConfMu.Lock()
	defer zonesConfMu.Unlock()
	raw, err := os.ReadFile(zonesConfPath)
	if err != nil {
		log.Printf("revoke ACME DNS key %s: %v", domain, err)
		return
	}
	conf, _ := rewriteAcmeConf(string(raw), domain, "")
	if err := commitAcmeConf(conf, raw); err != nil {
		log.Printf("revoke ACME DNS key %s: %v", domain, err)
		return
	}
	removeAcmeKey(domain)
}

// writeAcmeKey stores the key for nsupdate -k, root only, replacing it atomically.
func writeAcmeKey(domain, keyLine string) error {
	if err := os.MkdirAll(acmeKeyDir, 0700); err != nil {
		return err
	}
	if err := os.Chmod(acmeKeyDir, 0700); err != nil {
		return err
	}
	path := acmeKeyPath(domain)
	temp := path + ".tmp"
	_ = os.Remove(temp)
	if err := os.WriteFile(temp, []byte(keyLine+"\n"), 0600); err != nil {
		return err
	}
	if err := os.Chown(temp, 0, 0); err != nil {
		_ = os.Remove(temp)
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		_ = os.Remove(temp)
		return err
	}
	return nil
}

// removeAcmeKey deletes the key file of domain; cleanupDNS calls it.
func removeAcmeKey(domain string) {
	_ = os.Remove(acmeKeyPath(domain))
	_ = os.Remove(acmeKeyPath(domain) + ".tmp")
}

// acmeDNSPrepare creates the key for domain, lets it update the zone's challenge record,
// and writes the certbot auth and cleanup hooks.
func acmeDNSPrepare(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	// The key name and file name must stay within DNS and file name limits.
	if !domainRE.MatchString(domain) || len(domain) > 240 {
		return nil, errors.New("invalid domain")
	}
	if _, err := exec.LookPath("nsupdate"); err != nil {
		return nil, errors.New("nsupdate is not installed")
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	keyLine := fmt.Sprintf("%s { algorithm hmac-sha256; secret \"%s\"; };", acmeKeyLine(domain), base64.StdEncoding.EncodeToString(secret))
	zonesConfMu.Lock()
	defer zonesConfMu.Unlock()
	raw, err := os.ReadFile(zonesConfPath)
	if err != nil {
		return nil, err
	}
	conf, found := rewriteAcmeConf(string(raw), domain, keyLine)
	if !found {
		return nil, errors.New("DNS zone not found")
	}
	// Write the key file first: a failed commit then leaves only an unused file.
	if err := writeAcmeKey(domain, keyLine); err != nil {
		return nil, err
	}
	if err := commitAcmeConf(conf, raw); err != nil {
		return nil, err
	}
	// The hooks check their input: the domain names the key file to read.
	check := `domain="${CERTBOT_DOMAIN:?}"
case "$domain" in .*|*..*|*[!a-z0-9.-]*) echo "invalid domain" >&2; exit 1;; esac
key="` + acmeKeyDir + `/${domain}.key"
`
	auth := `#!/bin/sh
set -eu
` + check + `value="${CERTBOT_VALIDATION:?}"
case "$value" in *[!A-Za-z0-9_-]*) echo "invalid validation" >&2; exit 1;; esac
nsupdate -k "$key" <<EOF
server 127.0.0.1
zone ${domain}.
update delete _acme-challenge.${domain}. TXT
update add _acme-challenge.${domain}. 60 TXT "${value}"
send
EOF
sleep 2
`
	cleanup := `#!/bin/sh
set -eu
` + check + `nsupdate -k "$key" <<EOF
server 127.0.0.1
zone ${domain}.
update delete _acme-challenge.${domain}. TXT
send
EOF
`
	for path, script := range map[string]string{acmeAuthHook: auth, acmeCleanupHook: cleanup} {
		// Rewrite only on change: a running certbot may be reading the hook.
		if old, err := os.ReadFile(path); err == nil && string(old) == script {
			continue
		}
		if err := os.WriteFile(path+".tmp", []byte(script), 0755); err != nil {
			return nil, err
		}
		if err := os.Rename(path+".tmp", path); err != nil {
			_ = os.Remove(path + ".tmp")
			return nil, err
		}
	}
	return map[string]any{"domain": domain, "zone": domain, "authHook": acmeAuthHook, "cleanupHook": acmeCleanupHook}, nil
}

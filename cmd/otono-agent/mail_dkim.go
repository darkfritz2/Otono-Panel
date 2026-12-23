package main

// DKIM signing with OpenDKIM (mail.dkim): one 2048-bit key per mail domain, selector
// "otono", in /etc/opendkim/keys/<domain>/. Each call also rewrites /etc/opendkim.conf and
// the key and signing tables, restarts OpenDKIM and adds its milter to Postfix. The control
// plane publishes the TXT record this op returns.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// mailDKIM sets up signing for the domain in payload and returns the DNS record value.
// An existing key is kept unless "rotate" is true.
func mailDKIM(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	if _, err := exec.LookPath("opendkim-genkey"); err != nil {
		return nil, errors.New("opendkim is not installed")
	}
	keyDir := filepath.Join("/etc/opendkim/keys", domain)
	state := func() (all string) {
		for _, path := range []string{"/etc/opendkim.conf", "/etc/opendkim/KeyTable", "/etc/opendkim/SigningTable", "/etc/opendkim/TrustedHosts"} {
			raw, _ := os.ReadFile(path)
			all += string(raw) + "\x00"
		}
		return all
	}
	before, newKey := state(), false
	if err := os.MkdirAll(keyDir, 0750); err != nil {
		return nil, err
	}
	selector := "otono"
	// The panel runs this for every mail domain: an existing key is kept (a new one would
	// break signatures until DNS catches up); "rotate" makes a new one.
	rotate, _ := payload["rotate"].(bool)
	if rotate || !fileExists(filepath.Join(keyDir, selector+".private")) || !fileExists(filepath.Join(keyDir, selector+".txt")) {
		// Made beside the old key and moved in: a failed run leaves the domain its key.
		fresh, err := os.MkdirTemp(keyDir, ".new-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(fresh)
		if out, err := exec.Command("opendkim-genkey", "-b", "2048", "-d", domain, "-s", selector, "-D", fresh).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("opendkim-genkey: %s", strings.TrimSpace(string(out)))
		}
		for _, name := range []string{selector + ".private", selector + ".txt"} {
			if err := renameSynced(filepath.Join(fresh, name), filepath.Join(keyDir, name)); err != nil {
				return nil, err
			}
		}
		newKey = true
	}
	_ = exec.Command("chown", "-R", "opendkim:opendkim", "/etc/opendkim").Run()
	_ = os.Chmod(filepath.Join(keyDir, selector+".private"), 0600)
	keyTable := "/etc/opendkim/KeyTable"
	signingTable := "/etc/opendkim/SigningTable"
	trusted := "/etc/opendkim/TrustedHosts"
	if err := upsertMailLine(keyTable, selector+"._domainkey."+domain+" "+domain+":"+selector+":"+filepath.Join(keyDir, selector+".private")); err != nil {
		return nil, err
	}
	if err := upsertMailLine(signingTable, "*@"+domain+" "+selector+"._domainkey."+domain); err != nil {
		return nil, err
	}
	trustedHosts := "127.0.0.1\nlocalhost\n"
	_ = writeFileSynced(trusted, []byte(trustedHosts), 0644)
	_ = os.MkdirAll("/run/opendkim", 0775)
	_ = exec.Command("chown", "opendkim:opendkim", "/run/opendkim").Run()
	_ = exec.Command("usermod", "-aG", "opendkim", "postfix").Run()
	config := `# Otono Panel OpenDKIM
Syslog yes
UMask 002
Mode sv
SubDomains no
AutoRestart yes
Canonicalization relaxed/simple
Socket local:/run/opendkim/opendkim.sock
PidFile /run/opendkim/opendkim.pid
KeyTable /etc/opendkim/KeyTable
SigningTable refile:/etc/opendkim/SigningTable
ExternalIgnoreList refile:/etc/opendkim/TrustedHosts
InternalHosts refile:/etc/opendkim/TrustedHosts
`
	if err := writeFileSynced("/etc/opendkim.conf", []byte(config), 0644); err != nil {
		return nil, err
	}
	_ = exec.Command("systemctl", "enable", "--now", "opendkim").Run()
	// Mail sent during a restart leaves unsigned: only when there is something new to read.
	if newKey || state() != before {
		_ = exec.Command("systemctl", "restart", "opendkim").Run()
	}
	// The DNS TXT record is created by the control plane after this operation,
	// so a testkey DNS lookup is expected to fail on first enable.  Key
	// generation and the local signing table are the authoritative checks here.
	_ = exec.Command("opendkim-testkey", "-d", domain, "-s", selector).Run()
	// Only OpenDKIM is added; scanner milters stay out of non_smtpd_milters.
	if err := ensureDKIMMilter(); err != nil {
		return nil, err
	}
	txt, _ := os.ReadFile(filepath.Join(keyDir, selector+".txt"))
	// The .txt file is a zone-file fragment: join its quoted pieces into one record value.
	record := ""
	if text := string(txt); strings.Contains(text, "v=DKIM1") {
		start := strings.Index(text, "\"")
		end := strings.LastIndex(text, "\"")
		if start >= 0 && end > start {
			record = text[start+1 : end]
			record = strings.ReplaceAll(record, "\"", "")
			record = strings.Join(strings.Fields(record), "")
			record = strings.ReplaceAll(record, ";", "; ")
		}
	}
	return map[string]any{"domain": domain, "selector": selector, "record": record, "keyPath": filepath.Join(keyDir, selector+".private")}, nil
}

// upsertMailLine replaces the line of path that starts with line's first field, or adds
// line. A file that cannot be read stays as it is: it holds every domain's entries.
func upsertMailLine(path, line string) error {
	raw, err := readMailMap(path)
	if err != nil {
		return err
	}
	key := strings.Fields(line)[0]
	lines := []string{}
	for _, existing := range strings.Split(raw, "\n") {
		if strings.TrimSpace(existing) == "" {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(existing), key+" ") {
			continue
		}
		lines = append(lines, existing)
	}
	lines = append(lines, line)
	slices.Sort(lines) // the same entries give the same file, so nothing restarts for it
	return writeFileAtomic(path, []byte(strings.Join(lines, "\n")+"\n"), 0644)
}

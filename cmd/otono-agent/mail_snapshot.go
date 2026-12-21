package main

// Snapshots of the hand-edited mail configuration: the mail filter settings, the panel's
// SpamAssassin rules and Postfix's main.cf and master.cf. Taken by hand and before every change
// made through the panel's editors; export, compare (with a diff) and restore, also from an
// uploaded snapshot. Panel-generated maps and DKIM keys are never in a snapshot.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	mailSnapDir  = mailScanDir + "/snapshots"
	mailSnapIDRE = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[a-z-]{1,20}$`)
	// The files, as stored in the archive (no leading /).
	mailSnapFiles = []string{strings.TrimPrefix(mailScanConfPath, "/"), strings.TrimPrefix(saCustomPath, "/"), "etc/postfix/main.cf", "etc/postfix/master.cf"}
)

const mailSnapKeep = 30

var mailSnapMu sync.Mutex

// mailSnapshot saves the current files; reason is a short word (manual, postfix, sa-rules,
// before-restore).
func mailSnapshot(reason string) (string, error) {
	mailSnapMu.Lock()
	defer mailSnapMu.Unlock()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, name := range mailSnapFiles {
		raw, err := readNoFollow("/" + name)
		if err != nil {
			return "", err
		}
		if raw == nil {
			continue
		}
		if len(raw) > 1<<20 {
			return "", fmt.Errorf("/%s is over 1 MB: not kept in a snapshot", name)
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(raw)), ModTime: time.Now(), Typeflag: tar.TypeReg}); err != nil {
			return "", err
		}
		if _, err := tw.Write(raw); err != nil {
			return "", err
		}
	}
	if err := tw.Close(); err != nil {
		return "", err
	}
	if err := zw.Close(); err != nil {
		return "", err
	}
	if err := os.MkdirAll(mailSnapDir, 0700); err != nil {
		return "", err
	}
	stamp := time.Now().UTC().Format("20060102-150405")
	id := stamp + "-" + reason
	for i := 1; fileExists(filepath.Join(mailSnapDir, id+".tar.gz")) && i < 20; i++ {
		id = stamp + "-" + reason + strings.Repeat("-", i)
	} // same second
	if err := writeFileAtomic(filepath.Join(mailSnapDir, id+".tar.gz"), buf.Bytes(), 0600); err != nil {
		return "", err
	}
	mailSnapPrune()
	return id, nil
}

// mailSnapPrune keeps the newest mailSnapKeep snapshots (ids sort by time).
func mailSnapPrune() {
	files, _ := os.ReadDir(mailSnapDir)
	ids := []string{}
	for _, f := range files {
		if id, ok := strings.CutSuffix(f.Name(), ".tar.gz"); ok && mailSnapIDRE.MatchString(id) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	for len(ids) > mailSnapKeep {
		_ = os.Remove(filepath.Join(mailSnapDir, ids[0]+".tar.gz"))
		ids = ids[1:]
	}
}

// snapshotBefore: a snapshot before a change through an editor; a failure is logged, not fatal.
func snapshotBefore(reason string) {
	if _, err := mailSnapshot(reason); err != nil {
		log.Printf("mail configuration snapshot: %v", err)
	}
}

// mailSnapList: the stored snapshots, newest first.
func mailSnapList() map[string]any {
	files, _ := os.ReadDir(mailSnapDir)
	items := []map[string]any{}
	for _, f := range files {
		id, ok := strings.CutSuffix(f.Name(), ".tar.gz")
		if !ok || !mailSnapIDRE.MatchString(id) {
			continue
		}
		info, err := f.Info()
		if err != nil {
			continue
		}
		t, _ := time.Parse("20060102-150405", id[:15])
		items = append(items, map[string]any{"id": id, "time": t.Format(time.RFC3339), "reason": strings.TrimRight(id[16:], "-"), "size": info.Size()})
	}
	slices.Reverse(items)
	return map[string]any{"items": items}
}

// mailSnapRead: the files of a stored snapshot (id) or of an uploaded one (dataB64).
func mailSnapRead(payload map[string]any) (map[string][]byte, string, error) {
	var raw []byte
	var err error
	label := "upload"
	if id := str(payload, "id"); id != "" {
		if !mailSnapIDRE.MatchString(id) {
			return nil, "", errors.New("snapshot not found")
		}
		raw, err = readNoFollow(filepath.Join(mailSnapDir, id+".tar.gz"))
		if err != nil || raw == nil {
			return nil, "", errors.New("snapshot not found")
		}
		label = id
	} else {
		raw, err = base64.StdEncoding.DecodeString(str(payload, "dataB64"))
		if err != nil || len(raw) == 0 {
			return nil, "", errors.New("give a snapshot")
		}
		if len(raw) > 700<<10 {
			return nil, "", errors.New("snapshot over 700 KB")
		}
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, "", errors.New("not a snapshot (.tar.gz)")
	}
	tr := tar.NewReader(io.LimitReader(zr, 8<<20))
	files := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "", errors.New("the snapshot is damaged")
		}
		name := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(h.Name)), "/")
		// Only the four known paths, as regular files: an uploaded archive cannot name another file.
		if h.Typeflag != tar.TypeReg || !slices.Contains(mailSnapFiles, name) {
			return nil, "", fmt.Errorf("unexpected entry %q: only the mail configuration files may be in a snapshot", clean(h.Name, 80))
		}
		if h.Size > 1<<20 {
			return nil, "", fmt.Errorf("%s is over 1 MB", name)
		}
		data, err := io.ReadAll(io.LimitReader(tr, 1<<20+1))
		if err != nil {
			return nil, "", errors.New("the snapshot is damaged")
		}
		files[name] = data
	}
	if len(files) == 0 {
		return nil, "", errors.New("the snapshot is empty")
	}
	return files, label, nil
}

// mailSnapCompare: each file as same, changed (with a diff), only in the snapshot, or only on
// the server.
func mailSnapCompare(payload map[string]any) (map[string]any, error) {
	files, label, err := mailSnapRead(payload)
	if err != nil {
		return nil, err
	}
	items := []map[string]any{}
	for _, name := range mailSnapFiles {
		snap, inSnap := files[name]
		cur, _ := readNoFollow("/" + name)
		item := map[string]any{"path": "/" + name}
		switch {
		case !inSnap && cur == nil:
			continue
		case !inSnap:
			item["status"] = "not in snapshot"
		case cur == nil:
			item["status"] = "new"
			item["diff"] = unifiedDiff(nil, snap, name)
		case bytes.Equal(cur, snap):
			item["status"] = "same"
		default:
			item["status"] = "changed"
			item["diff"] = unifiedDiff(cur, snap, name)
		}
		items = append(items, item)
	}
	return map[string]any{"snapshot": label, "items": items}, nil
}

// unifiedDiff runs diff -u on the server file and the snapshot's (at most 64 KB of output).
func unifiedDiff(cur, snap []byte, name string) string {
	dir, err := os.MkdirTemp(mailScanDir, "snapdiff-")
	if err != nil {
		return ""
	}
	defer os.RemoveAll(dir)
	a, b := filepath.Join(dir, "current"), filepath.Join(dir, "snapshot")
	if os.WriteFile(a, cur, 0600) != nil || os.WriteFile(b, snap, 0600) != nil {
		return ""
	}
	out, _ := outFor(15*time.Second, "diff", "-u", "--label", "/"+name+" (now)", "--label", "/"+name+" (snapshot)", a, b)
	return truncate(string(out), 64<<10)
}

// mailSnapRestore {id|dataB64, files[]} puts the chosen files back, each checked first: the
// filter settings must parse, main.cf and master.cf must pass postfix check on a staged copy,
// the rules go through the rules editor (lint, spamd restart). A snapshot is taken first;
// Postfix files are put back if Postfix does not reload.
func mailSnapRestore(payload map[string]any) (map[string]any, error) {
	files, _, err := mailSnapRead(payload)
	if err != nil {
		return nil, err
	}
	chosen := []string{}
	if list, ok := payload["files"].([]any); ok {
		for _, v := range list {
			p, _ := v.(string)
			name := strings.TrimPrefix(p, "/")
			if _, ok := files[name]; ok && !slices.Contains(chosen, name) {
				chosen = append(chosen, name)
			}
		}
	}
	if len(chosen) == 0 {
		return nil, errors.New("choose the files to restore")
	}
	// Check everything before changing anything.
	var cfg scanConfig
	cfgName := strings.TrimPrefix(mailScanConfPath, "/")
	if slices.Contains(chosen, cfgName) {
		if err := json.Unmarshal(files[cfgName], &cfg); err != nil {
			return nil, errors.New("the filter settings in the snapshot do not parse")
		}
		if err := validScanConfig(&cfg); err != nil {
			return nil, fmt.Errorf("filter settings: %w", err)
		}
		for d := range cfg.Domains {
			if !hostedLocally(d) {
				delete(cfg.Domains, d)
			}
		} // forgotten since: their lists stay gone
		for d, p := range cfg.Domains {
			if !domainRE.MatchString(d) || validScanPolicy(p) != nil || validEffective(effectivePolicy(cfg, d)) != nil {
				return nil, fmt.Errorf("filter settings: invalid policy for %q", clean(d, 80))
			}
		}
	}
	saName := strings.TrimPrefix(saCustomPath, "/")
	if slices.Contains(chosen, saName) {
		if err := validSARules(string(files[saName])); err != nil {
			return nil, err
		}
	}
	postfixChosen := slices.Contains(chosen, "etc/postfix/main.cf") || slices.Contains(chosen, "etc/postfix/master.cf")
	// After the lock is released (it takes the same lock): the panel's own master.cf services.
	postfixRestored := false
	defer func() {
		if !postfixRestored {
			return
		}
		if err := ensureBoxtrapperTransport(); err != nil {
			log.Printf("restore: mail filter transport: %v", err)
		}
		if err := senderIPResync(); err != nil {
			log.Printf("restore: sender address services: %v", err)
		}
		if err := pipeResync(); err != nil { // an older main.cf lacks the pipe forwarder settings
			log.Printf("restore: pipe forwarders: %v", err)
		}
		if _, err := refreshSuspendAliases(); err != nil { // restored forwarders of suspended domains
			log.Printf("restore: suspended forwarders: %v", err)
		}
		if err := reloadPostfix(); err != nil {
			log.Printf("restore: postfix reload: %v", err)
		}
	}()
	masterCfMu.Lock()
	defer masterCfMu.Unlock()
	if postfixChosen {
		stage, err := os.MkdirTemp(mailScanDir, "snapstage-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(stage)
		for _, n := range []string{"main.cf", "master.cf"} {
			data, ok := files["etc/postfix/"+n]
			if !ok || !slices.Contains(chosen, "etc/postfix/"+n) {
				data, _ = os.ReadFile("/etc/postfix/" + n)
			}
			if err := os.WriteFile(filepath.Join(stage, n), data, 0644); err != nil {
				return nil, err
			}
		}
		if out, err := runFor(60*time.Second, "postfix", "-c", stage, "check"); err != nil || strings.Contains(out, "fatal:") || strings.Contains(out, "error:") {
			return nil, fmt.Errorf("postfix check refused the snapshot's Postfix files: %s", lastLines(strings.ReplaceAll(out, stage, "/etc/postfix"), 4))
		}
	}
	before, err := mailSnapshot("before-restore")
	if err != nil {
		return nil, fmt.Errorf("snapshot before restoring: %w", err)
	}
	done := []string{}
	if postfixChosen {
		old := map[string][]byte{}
		rollback := func() {
			for n, data := range old {
				_ = writeFileAtomic("/etc/postfix/"+n, data, 0644)
			}
			_ = reloadPostfix()
		}
		// The settings the panel owns keep their current values (milters, maps, filter, TLS).
		managed := map[string]string{}
		if slices.Contains(chosen, "etc/postfix/main.cf") {
			for key := range postfixManaged {
				v, err := postconfValue(key)
				if err != nil {
					return nil, fmt.Errorf("read %s: %w", key, err)
				}
				managed[key] = v
			}
		}
		for _, n := range []string{"main.cf", "master.cf"} {
			name := "etc/postfix/" + n
			if !slices.Contains(chosen, name) {
				continue
			}
			data, err := os.ReadFile("/" + name)
			if err != nil {
				rollback()
				return nil, err
			}
			old[n] = data
			if err := writeFileAtomic("/"+name, files[name], 0644); err != nil {
				rollback()
				return nil, err
			}
		}
		for key, v := range managed {
			if now, err := postconfValue(key); err == nil && now == v {
				continue
			}
			if out, err := runFor(30*time.Second, "postconf", "-e", key+"="+v); err != nil {
				rollback()
				return nil, fmt.Errorf("keep %s: %s", key, lastLines(out, 2))
			}
		}
		if err := reloadPostfix(); err != nil {
			rollback()
			return nil, fmt.Errorf("Postfix did not reload with the snapshot's files, the previous ones were put back: %w", err)
		}
		postfixRestored = true
		for n := range old {
			done = append(done, "/etc/postfix/"+n)
		}
	}
	if slices.Contains(chosen, cfgName) {
		mailScanCfgMu.Lock()
		cfg.Enabled = mailScannerEngine() // one switch (msFilter); the live file may be damaged
		err := applyScanConfig(cfg)
		mailScanCfgMu.Unlock()
		if err != nil {
			return map[string]any{"restored": done, "snapshotBefore": before, "error": "filter settings not restored: " + err.Error()}, nil
		}
		done = append(done, mailScanConfPath)
	}
	result := map[string]any{"restored": done, "snapshotBefore": before}
	if slices.Contains(chosen, saName) {
		if _, err := saRulesSet(string(files[saName])); err != nil {
			result["error"] = "SpamAssassin rules not restored: " + err.Error()
		} else {
			result["restored"] = append(done, saCustomPath)
		}
	}
	return result, nil
}

// postfixManaged: main.cf parameters the panel sets itself (mailConfigure, the filter, milters,
// archiving): an edit would be overwritten or would break the panel's mail.
var postfixManaged = map[string]bool{
	"inet_interfaces": true, "virtual_mailbox_domains": true, "relay_domains": true, "parent_domain_matches_subdomains": true,
	"virtual_mailbox_maps": true, "virtual_alias_maps": true, "virtual_uid_maps": true, "virtual_gid_maps": true, "virtual_mailbox_base": true,
	"home_mailbox": true, "smtpd_sasl_type": true, "smtpd_sasl_path": true, "virtual_transport": true, "smtpd_sasl_auth_enable": true,
	"smtpd_recipient_restrictions": true, "default_rbl_reply": true, "smtpd_policy_service_default_action": true, "content_filter": true, "header_checks": true, "nested_header_checks": true,
	"smtpd_milters": true, "non_smtpd_milters": true, "milter_default_action": true, "milter_connect_macros": true, "always_bcc": true, "local_recipient_maps": true, "transport_maps": true,
	"relayhost": true, "smtp_sasl_auth_enable": true, "smtp_sasl_password_maps": true, "smtp_sasl_security_options": true, "smtp_sasl_tls_security_options": true, "smtp_tls_policy_maps": true, // smarthost (mail_relay.go)
	"smtpd_tls_cert_file": true, "smtpd_tls_key_file": true, "smtpd_tls_security_level": true, "smtp_tls_security_level": true,
	"smtpd_tls_protocols": true, "smtpd_tls_mandatory_protocols": true,
	"sender_dependent_default_transport_maps": true, // Settings > Mail, mail from the account's IP
	// SMTP checks > Hardening (mail_smtpchecks.go): set there, not by hand.
	"smtpd_tls_auth_only": true, "smtpd_helo_required": true, "smtpd_helo_restrictions": true, "smtpd_error_sleep_time": true,
	"smtpd_soft_error_limit": true, "smtpd_hard_error_limit": true, "smtpd_client_connection_rate_limit": true, "smtpd_recipient_limit": true,
}

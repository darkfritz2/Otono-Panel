package main

// Mail archive (a copy of every message the filter handles for a domain of this server, kept
// for ArchiveDays) and the editor of the panel's own SpamAssassin rules file.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	mailScanArchiveDir = mailScanDir + "/archive" // a var so tests can point it elsewhere
	archiveIDRE        = regexp.MustCompile(`^([0-9]{8})-([0-9a-f]{24})$`)
	archiveUsage       struct {
		sync.Mutex
		at     time.Time
		total  int64
		warned time.Time
	}
)

// archiveRecount walks the archive without holding the lock (it can be large), then swaps the
// total in. Housekeeping runs it; between runs the total is kept up as messages are added.
func archiveRecount() {
	var total int64
	days, _ := os.ReadDir(mailScanArchiveDir)
	for _, d := range days {
		files, _ := os.ReadDir(filepath.Join(mailScanArchiveDir, d.Name()))
		for _, f := range files {
			if info, err := f.Info(); err == nil {
				total += info.Size()
			}
		}
	}
	archiveUsage.Lock()
	archiveUsage.total, archiveUsage.at = total, time.Now()
	archiveUsage.Unlock()
}

// archiveStore keeps a copy of the message as received. Best effort: mail is never held up
// or refused because the archive is full or unwritable.
// planned is the filter's action (deliver, junk, quarantine, delete): kept with the copy.
func archiveStore(cfg scanConfig, meta *scanMeta, message, planned string) {
	if !cfg.Archive {
		return
	}
	size := int64(len(message)) + 2048
	archiveUsage.Lock()
	if archiveUsage.total+size > int64(cfg.ArchiveMB)<<20 {
		if time.Since(archiveUsage.warned) > time.Hour {
			log.Printf("mail archive full (%d MB): messages are not archived", cfg.ArchiveMB)
			archiveUsage.warned = time.Now()
		}
		archiveUsage.Unlock()
		return
	}
	archiveUsage.total += size
	archiveUsage.Unlock()
	secret, err := randomSecret()
	if err != nil {
		return
	}
	day := time.Now().UTC().Format("20060102")
	dir := filepath.Join(mailScanArchiveDir, day)
	if err := os.MkdirAll(dir, 0700); err != nil {
		log.Printf("mail archive: %v", err)
		return
	}
	id := day + "-" + secret[:24]
	m := *meta
	m.ID, m.Archive, m.Action = "", id, planned
	raw, _ := json.Marshal(m)
	base := filepath.Join(dir, secret[:24])
	if err := os.WriteFile(base+".eml", []byte(message), 0600); err != nil {
		log.Printf("mail archive: %v", err)
		_ = os.Remove(base + ".eml")
		return
	}
	if err := os.WriteFile(base+".json", raw, 0600); err != nil {
		log.Printf("mail archive: %v", err)
		_ = os.Remove(base + ".eml")
		return
	}
	meta.Archive = id
}

// archiveLoad reads an archived message. The id is checked first: its parts are a folder
// and a file name.
func archiveLoad(id string) (scanMeta, string, error) {
	var meta scanMeta
	m := archiveIDRE.FindStringSubmatch(id)
	if m == nil {
		return meta, "", errors.New("message not found")
	}
	base := filepath.Join(mailScanArchiveDir, m[1], m[2])
	raw, err := readNoFollow(base + ".json")
	if err != nil || raw == nil || json.Unmarshal(raw, &meta) != nil {
		return meta, "", errors.New("message not found")
	}
	body, err := readNoFollow(base + ".eml")
	if err != nil || body == nil {
		return meta, "", errors.New("message not found")
	}
	meta.Archive = id
	return meta, string(body), nil
}

// archiveClean: day folders past the retention go (also while archiving is off); forget, if
// given, drops one domain's messages everywhere.
func archiveClean(days int, forget string) {
	cutoff := time.Now().UTC().AddDate(0, 0, -days).Format("20060102")
	dirs, _ := os.ReadDir(mailScanArchiveDir)
	for _, d := range dirs {
		if !d.IsDir() || len(d.Name()) != 8 {
			continue
		}
		path := filepath.Join(mailScanArchiveDir, d.Name())
		if d.Name() < cutoff {
			_ = os.RemoveAll(path)
			continue
		}
		if forget == "" {
			continue
		}
		files, _ := os.ReadDir(path)
		for _, f := range files {
			name, ok := strings.CutSuffix(f.Name(), ".json")
			if !ok {
				continue
			}
			var m scanMeta
			if raw, err := readNoFollow(filepath.Join(path, f.Name())); err == nil && raw != nil && json.Unmarshal(raw, &m) == nil && m.Domain == forget {
				_ = os.Remove(filepath.Join(path, name+".eml"))
				_ = os.Remove(filepath.Join(path, f.Name()))
			}
		}
	}
	archiveRecount()
}

// ---- SpamAssassin rules of the panel ----

const (
	saSiteDir    = "/etc/mail/spamassassin"
	saCustomPath = saSiteDir + "/zz-otono-custom.cf"
	saCustomMax  = 128 << 10
)

var (
	saHistoryDir = mailScanDir + "/sa-history"
	saHistoryRE  = regexp.MustCompile(`^[0-9]{19}$`)
	saMu         sync.Mutex
	// Code loading belongs in the .pre files: the panel's file holds rules and settings only.
	saForbidden = map[string]bool{"loadplugin": true, "tryplugin": true, "include": true, "file": true, "allow_user_rules": true,
		"pyzor_path": true, "dcc_path": true, "dcc_dccifd_path": true, "dcc_home": true, "razor_config": true, "extracttext_external": true, "extracttext_use": true,
		"bayes_path": true, "bayes_store_module": true, "auto_whitelist_path": true, "auto_whitelist_factory": true, "auto_whitelist_db_modules": true,
		"txrep_factory": true, "txrep_path": true, "bayes_sql_override_username": true}
)

// saRulesGet: the current file and the list of earlier versions; with version, that version.
func saRulesGet(version string) (map[string]any, error) {
	if version != "" {
		if !saHistoryRE.MatchString(version) {
			return nil, errors.New("version not found")
		}
		raw, err := readNoFollow(filepath.Join(saHistoryDir, version+".cf"))
		if err != nil || raw == nil {
			return nil, errors.New("version not found")
		}
		return map[string]any{"id": version, "content": string(raw)}, nil
	}
	raw, err := readNoFollow(saCustomPath)
	if err != nil {
		return nil, err
	}
	hist := []map[string]any{}
	files, _ := os.ReadDir(saHistoryDir)
	for _, f := range files {
		id, ok := strings.CutSuffix(f.Name(), ".cf")
		if !ok || !saHistoryRE.MatchString(id) {
			continue
		}
		info, err := f.Info()
		if err != nil {
			continue
		}
		var ns int64
		fmt.Sscan(id, &ns)
		hist = append(hist, map[string]any{"id": id, "time": time.Unix(0, ns).UTC().Format(time.RFC3339), "size": info.Size()})
	}
	sort.Slice(hist, func(i, j int) bool { return hist[i]["id"].(string) > hist[j]["id"].(string) })
	_, lintable := exec.LookPath("spamassassin")
	return map[string]any{"path": saCustomPath, "content": string(raw), "exists": raw != nil, "history": hist, "available": lintable == nil}, nil
}

// validSARules refuses directives that load code or point SpamAssassin at other files or
// databases (saForbidden).
func validSARules(content string) error {
	if len(content) > saCustomMax {
		return errors.New("the rules file is limited to 128 KB")
	}
	if strings.ContainsRune(content, 0) {
		return errors.New("the rules contain a NUL byte")
	}
	for i, line := range strings.Split(content, "\n") {
		key := saDirective(line)
		if saForbidden[key] || strings.HasPrefix(key, "bayes_sql_") || strings.HasPrefix(key, "user_scores_") || strings.HasPrefix(key, "txrep_") || strings.HasSuffix(key, "_dsn") {
			return fmt.Errorf("line %d: %s is not allowed here: it loads code or opens files (use the .pre and local.cf files)", i+1, key)
		}
	}
	return nil
}

// saDirective: the directive of a line as SpamAssassin reads it ("lang xx" prefixes stripped,
// lower case, "-" read as "_").
func saDirective(line string) string {
	f := strings.Fields(line)
	for len(f) >= 3 && strings.EqualFold(f[0], "lang") {
		f = f[2:]
	}
	if len(f) == 0 {
		return ""
	}
	return strings.ReplaceAll(strings.ToLower(f[0]), "-", "_")
}

// saRulesSet checks the rules with spamassassin --lint on a copy of the site configuration,
// keeps the current file in the history, installs the new one and restarts spamd. If spamd does
// not come back, the previous file is put back.
func saRulesSet(content string) (map[string]any, error) {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	if err := validSARules(content); err != nil {
		return nil, err
	}
	if _, err := exec.LookPath("spamassassin"); err != nil {
		return nil, errors.New("SpamAssassin is not installed")
	}
	saMu.Lock()
	defer saMu.Unlock()
	// The check runs as the milter's unprivileged user where it exists: the rules are parsed
	// before anything is installed.
	lintUser, _ := user.Lookup("sa-milt")
	stage, err := os.MkdirTemp("", "otono-sa-lint-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)
	home := filepath.Join(stage, "home")
	if err := os.Mkdir(home, 0700); err != nil {
		return nil, err
	}
	if lintUser != nil {
		uid, _ := strconv.Atoi(lintUser.Uid)
		gid, _ := strconv.Atoi(lintUser.Gid)
		if err := os.Chown(home, uid, gid); err != nil {
			return nil, err
		}
		if err := os.Chmod(stage, 0755); err != nil {
			return nil, err
		}
	}
	entries, err := os.ReadDir(saSiteDir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || e.Name() == filepath.Base(saCustomPath) || !(strings.HasSuffix(e.Name(), ".cf") || strings.HasSuffix(e.Name(), ".pre")) {
			continue
		}
		raw, err := readNoFollow(filepath.Join(saSiteDir, e.Name()))
		if err != nil || raw == nil {
			continue
		}
		if err := writeReadable(filepath.Join(stage, e.Name()), raw); err != nil {
			return nil, err
		}
	}
	if err := writeReadable(filepath.Join(stage, filepath.Base(saCustomPath)), []byte(content)); err != nil {
		return nil, err
	}
	lint := []string{"env", "HOME=" + home, "spamassassin", "--lint", "--siteconfigpath=" + stage}
	if lintUser != nil {
		lint = append([]string{"runuser", "-u", "sa-milt", "--"}, lint...)
	}
	if out, err := runFor(2*time.Minute, lint[0], lint[1:]...); err != nil {
		return nil, fmt.Errorf("spamassassin --lint refused the rules: %s", lastLines(strings.ReplaceAll(out, stage, saSiteDir), 15))
	}
	prev, err := readNoFollow(saCustomPath)
	if err != nil {
		return nil, err
	}
	if string(prev) == content {
		return map[string]any{"changed": false}, nil
	} // also: no file and nothing to save
	if prev != nil {
		if err := os.MkdirAll(saHistoryDir, 0700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(saHistoryDir, fmt.Sprintf("%019d.cf", time.Now().UnixNano())), prev, 0600); err != nil {
			return nil, err
		}
		saHistoryPrune(20)
	}
	install := func(data []byte) error {
		if data == nil || strings.TrimSpace(string(data)) == "" {
			if err := os.Remove(saCustomPath); err != nil && !os.IsNotExist(err) {
				return err
			}
			return nil
		}
		if err := writeFileAtomic(saCustomPath, data, 0644); err != nil {
			return err
		}
		_ = os.Chmod(saCustomPath, 0644) // the agent's umask is 0077; spamd's children read it too
		_ = exec.Command("restorecon", saCustomPath).Run()
		return nil
	}
	if err := install([]byte(content)); err != nil {
		return nil, err
	}
	if !unitActive("spamassassin") {
		return map[string]any{"changed": true, "restarted": false}, nil
	}
	restart := func() bool {
		_, _ = runFor(time.Minute, "systemctl", "restart", "spamassassin")
		time.Sleep(2 * time.Second)
		return unitActive("spamassassin")
	}
	if restart() {
		return map[string]any{"changed": true, "restarted": true}, nil
	}
	if err := install(prev); err != nil {
		return nil, fmt.Errorf("spamd did not start with the new rules, and the old file could not be put back: %w", err)
	}
	restart()
	return nil, errors.New("spamd did not start with the new rules: the previous rules were put back")
}

// saHistoryPrune keeps the newest keep versions of the rules file.
func saHistoryPrune(keep int) {
	files, _ := os.ReadDir(saHistoryDir) // sorted by name: oldest first
	ids := []string{}
	for _, f := range files {
		if id, ok := strings.CutSuffix(f.Name(), ".cf"); ok && saHistoryRE.MatchString(id) {
			ids = append(ids, f.Name())
		}
	}
	for len(ids) > keep {
		_ = os.Remove(filepath.Join(saHistoryDir, ids[0]))
		ids = ids[1:]
	}
}

// saRulesRestore installs an earlier version through saRulesSet, so it is checked like an edit.
func saRulesRestore(id string) (map[string]any, error) {
	if !saHistoryRE.MatchString(id) {
		return nil, errors.New("version not found")
	}
	raw, err := readNoFollow(filepath.Join(saHistoryDir, id+".cf"))
	if err != nil || raw == nil {
		return nil, errors.New("version not found")
	}
	return saRulesSet(string(raw))
}

// writeReadable: a file the lint user can read (the agent's umask is 0077).
func writeReadable(path string, data []byte) error {
	if err := os.WriteFile(path, data, 0644); err != nil {
		return err
	}
	return os.Chmod(path, 0644)
}

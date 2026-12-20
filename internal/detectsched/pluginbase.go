package detectsched

// Local baselines of plugins wordpress.org has no checksums for (premium plugins). The
// first complete hash of a plugin folder at a version is trusted (trust on first use) and
// later runs report PHP files that changed or appeared. An administrator can take a new
// baseline from a finding ("trust-baseline"). The baseline is per account and plugin
// folder, never shared between sites: one tenant's copy must not define "clean" for
// another's, and a site's own custom plugin may share a slug with someone else's.

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"
)

// pluginBaseline is the value of a "plugin:" scope in detection_baselines.
type pluginBaseline struct {
	Version string            `json:"version"`
	Source  string            `json:"source"` // first-seen (trust on first use) or admin
	By      string            `json:"by,omitempty"`
	At      string            `json:"at"`
	Files   map[string]string `json:"files"` // relative path -> sha256
}

// label says where the baseline comes from, for the finding's details.
func (b pluginBaseline) label() string {
	if b.Source == "admin" {
		return "trusted as clean by " + b.By + " at " + b.At
	}
	return "first seen at " + b.At + " (trust on first use, not an official checksum)"
}

// PluginScope is the baseline key of one plugin folder of an account. The folder is hashed:
// the scope column holds 191 characters.
func PluginScope(accountID int64, dir string) string {
	sum := sha256.Sum256([]byte(dir))
	return fmt.Sprintf("plugin:%d:%x", accountID, sum[:16])
}

func loadPluginBaseline(db *sql.DB, scope string) (pluginBaseline, bool) {
	var raw []byte
	var b pluginBaseline
	if db.QueryRow("SELECT value FROM detection_baselines WHERE scope=?", scope).Scan(&raw) != nil || json.Unmarshal(raw, &b) != nil {
		return b, false
	}
	return b, true
}

// savePluginBaseline stores a baseline. A first-seen one never replaces an existing row: a
// scan racing an administrator's trust must not overwrite it.
func savePluginBaseline(db *sql.DB, scope string, b pluginBaseline) error {
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	query := "INSERT INTO detection_baselines(scope,value) VALUES (?,?) ON DUPLICATE KEY UPDATE value=VALUES(value)"
	if b.Source == "first-seen" {
		query = "INSERT IGNORE INTO detection_baselines(scope,value) VALUES (?,?)"
	}
	_, err = db.Exec(query, scope, raw)
	return err
}

var sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// hashPlugin asks the agent for the sha256 of every PHP file of a plugin folder.
// incomplete is true when a cap was hit: the list is then partial and must never become a
// baseline, but it is still compared, so a huge file cannot hide the rest of the plugin.
func hashPlugin(endpoint, username, home, root, slug string) (files map[string]string, incomplete bool, err error) {
	var out struct {
		Files      map[string]string
		Incomplete bool
	}
	if err := call(endpoint, "detect.wphash", map[string]any{"username": username, "homeDir": home, "root": root, "slug": slug}, &out); err != nil {
		return nil, false, err
	}
	for path, sum := range out.Files {
		if !sha256RE.MatchString(sum) {
			return nil, false, errors.New("invalid hash of " + path)
		}
	}
	if out.Files == nil {
		out.Files = map[string]string{}
	}
	return out.Files, out.Incomplete, nil
}

// digestOf is one hash over a plugin's file list: the trust action refuses when the files
// changed after the scan that raised the finding.
func digestOf(files map[string]string) string {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	h := sha256.New()
	for _, p := range paths {
		fmt.Fprintf(h, "%s\x00%s\n", p, files[p])
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// diffPlugin returns the PHP files of now that differ from base and those base does not
// have, each sorted. A deleted file is not reported: removing code is not how a site is
// compromised, and plugins delete their own cache files.
func diffPlugin(base, now map[string]string) (changed, added []string) {
	for path, sum := range now {
		was, ok := base[path]
		switch {
		case !ok:
			added = append(added, path)
		case was != sum:
			changed = append(changed, path)
		}
	}
	sort.Strings(changed)
	sort.Strings(added)
	return changed, added
}

// verifyLocalPlugin checks one plugin against its local baseline, taking the baseline on
// first sight when first is set. It returns false when the plugin could not be checked fully.
func verifyLocalPlugin(db *sql.DB, n node, a account, root, slug, version string, first bool, record func(fileFinding)) bool {
	dir := root + "/wp-content/plugins/" + slug
	scope := PluginScope(a.id, dir)
	files, incomplete, err := hashPlugin(n.endpoint, a.username, a.home, root, slug)
	if err != nil {
		return false
	}
	base, have := loadPluginBaseline(db, scope)
	if !have {
		if incomplete {
			return false // a partial list never becomes a baseline
		}
		base = pluginBaseline{Version: version, Source: "first-seen", At: time.Now().UTC().Format(time.RFC3339), Files: files}
		if first && savePluginBaseline(db, scope, base) != nil {
			return false
		}
	}
	extra := map[string]any{"plugin": dir, "slug": slug, "version": version, "baseline": base.label(), "digest": digestOf(files)}
	if incomplete {
		delete(extra, "digest") // a partial list cannot be trusted
		record(fileFinding{Rule: "plugin-too-large", Severity: "warning",
			Title: "Plugin " + slug + " is too large to hash fully (more than 8000 PHP files, a file over 64 MB or 512 MB in all)",
			Path:  dir, Detail: "only the files read are compared", Extra: extra})
	}
	// The baseline shows later changes only: a copy with planted code has been so from the start.
	// Not said of a copy an administrator trusts; another version has its own finding below.
	if !incomplete && base.Version == version && base.Source != "admin" {
		record(fileFinding{Rule: "plugin-unverified", Severity: "info", Title: "Plugin " + slug + " " + version + " is not on wordpress.org: it cannot be verified",
			Path: dir, Detail: "compare it with a copy from its maker, then trust it from this finding", Extra: extra})
	}
	changed, added := diffPlugin(base.Files, files)
	// The version comes from the site's own files: a changed version is reported, never a
	// quiet new baseline, or an attacker could edit files and bump "Version:" to hide them.
	// Its finding lists what changed; the files are not reported one by one (an update
	// changes many).
	if base.Version != version {
		all := append(append([]string{}, changed...), added...)
		if len(all) > 20 {
			all = all[:20]
		}
		extra["baselineVersion"] = base.Version
		extra["changedFiles"], extra["newFiles"], extra["firstPaths"] = len(changed), len(added), all
		record(fileFinding{Rule: "plugin-version-changed", Severity: "warning",
			Title: fmt.Sprintf("Plugin %s changed from %s to %s since its local baseline (%d files changed, %d new)", slug, base.Version, version, len(changed), len(added)),
			Path:  dir, Detail: "trust the new version from this finding once the update is known to be genuine", Extra: extra})
		return !incomplete
	}
	for i, rel := range append(changed, added...) {
		if i >= 300 {
			return false // the rest stays unreported: the run is incomplete
		}
		f := fileFinding{Rule: "plugin-changed", Severity: "warning", Title: "File differs from the plugin's local baseline",
			Path: dir + "/" + rel, Detail: "sha256 " + files[rel], Extra: extra}
		if i >= len(changed) {
			f.Rule, f.Title = "plugin-new-php", "PHP file that is not in the plugin's local baseline"
		}
		record(f)
	}
	return !incomplete
}

// TrustPlugin takes a new baseline of one plugin folder from its files now, as the
// administrator by. dir is the folder the finding names, version the plugin version it saw
// and digest the digest of the files that scan saw: files changed since are refused.
func TrustPlugin(db *sql.DB, endpoint string, accountID int64, username, home, dir, version, digest, by string) (int, error) {
	root, slug, ok := splitPluginDir(dir)
	if !ok || !wpSlugRE.MatchString(slug) || !pluginVersionRE.MatchString(version) {
		return 0, errors.New("invalid plugin folder or version")
	}
	files, incomplete, err := hashPlugin(endpoint, username, home, root, slug)
	if err != nil {
		return 0, err
	}
	if incomplete {
		return 0, errors.New("plugin " + slug + " is too large to hash fully: it cannot get a baseline")
	}
	if digest == "" || digestOf(files) != digest {
		return 0, errors.New("the plugin's files changed since the check that raised this finding: run the Files check again and look at the new findings")
	}
	b := pluginBaseline{Version: version, Source: "admin", By: by, At: time.Now().UTC().Format(time.RFC3339), Files: files}
	if err := savePluginBaseline(db, PluginScope(accountID, dir), b); err != nil {
		return 0, err
	}
	return len(files), nil
}

var (
	pluginDirRE = regexp.MustCompile(`^(/.+)/wp-content/plugins/([^/]+)$`)
	// The agent's Version: header pattern; premium versions may be "2.1.0-PRO".
	pluginVersionRE = regexp.MustCompile(`^[0-9][0-9A-Za-z.\-]{0,30}$`)
)

// splitPluginDir splits ".../wp-content/plugins/<slug>" into the WordPress root and slug.
func splitPluginDir(dir string) (root, slug string, ok bool) {
	m := pluginDirRE.FindStringSubmatch(dir)
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

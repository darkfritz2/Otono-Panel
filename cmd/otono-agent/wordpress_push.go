package main

// Pushing a WordPress copy back over the live site it was made from (docs/APPS.md, "Pushing a copy
// to the live site"). Everything runs as the account user. What the push replaces is saved first in
// ~/.otono-wordpress; the same restore serves a push that fails and "Undo last push".

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	wpPushFolder = ".otono-wordpress" // in the home, 0700, outside every document root
	wpPushStep   = time.Hour          // the limit of one copy, dump or import
)

var wpTableRE = regexp.MustCompile(`^[A-Za-z0-9_$-]{1,64}$`)

// wpPushPart is one folder of the site that a push copies ("" is the site's own folder, without the
// folders in it). Only in a mirrored one a file that the copy lacks is deleted from the live site.
type wpPushPart struct {
	dir    string
	mirror bool
	absent bool // the copy does not have it: the live site's stays
}

// wpPushParts are the folders of WordPress itself, the content folder second. Any other folder may
// be another site, an app or the copy itself, and a copy holds old versions of those: a push leaves
// them alone.
func wpPushParts(folders map[string]string, uploads string) []wpPushPart {
	or := func(name, usual string) string {
		if folders[name] != "" {
			return folders[name]
		}
		return usual
	}
	content := or("WP_CONTENT_DIR", "wp-content")
	parts, seen := []wpPushPart{{dir: ""}}, map[string]bool{"": true}
	for _, p := range []wpPushPart{{dir: content}, {dir: uploads}, {dir: folders["UPLOADS"]}, {dir: content + "/uploads"},
		{dir: "wp-admin", mirror: true}, {dir: "wp-includes", mirror: true}, {dir: content + "/themes", mirror: true},
		{dir: or("WP_PLUGIN_DIR", content+"/plugins"), mirror: true}, {dir: or("WPMU_PLUGIN_DIR", content+"/mu-plugins"), mirror: true}} {
		if !seen[p.dir] {
			seen[p.dir] = true
			parts = append(parts, p)
		}
	}
	return parts
}

// wpPushRsync is the rsync command of parts[n]. What is left out is also safe from --delete. The
// caller checked the folder names (appRootRE): they are patterns here. The live site's files keep
// their modes; wpPushReadable opens new and replaced ones to the web server.
func wpPushRsync(parts []wpPushPart, n int, from, to string, dry bool) []string {
	part := parts[n]
	args := []string{"/usr/bin/rsync", "-rlt", "--omit-dir-times"}
	if part.mirror {
		args = append(args, "--delete")
	}
	if dry {
		args = append(args, "-n", "-8", "--out-format=%i|%l|%n")
	}
	if part.dir == "" { // .htaccess is merged, not copied
		args = append(args, "--exclude=/*/", "--exclude=/wp-config.php", "--exclude=/.htaccess", "--exclude=/.maintenance", "--exclude=/otono-login-*.php", "--exclude=/error_log")
		return append(args, from+"/", to+"/")
	}
	if n == 1 { // these belong to one site: the drop-ins of its cache, the cache and its error logs
		args = append(args, "--exclude=/object-cache.php", "--exclude=/advanced-cache.php", "--exclude=/cache", "--exclude=/debug*.log")
	}
	inside := []string{strings.TrimPrefix(from, to+"/")} // the copy itself, when it is in this folder
	for _, other := range parts {
		inside = append(inside, other.dir) // a part of its own
	}
	for _, dir := range inside {
		if rel, ok := strings.CutPrefix(dir, part.dir+"/"); ok {
			args = append(args, "--exclude=/"+rel)
		}
	}
	return append(args, filepath.Join(from, part.dir)+"/", filepath.Join(to, part.dir)+"/")
}

// wpPushPlan is what the push of the files will do, as rsync's dry run says it. Names are relative
// to the site and begin with "./".
type wpPushPlan struct {
	changed, added, addedDirs []string // changed: replaced or deleted
	size                      int64    // of what is copied
}

func (p *wpPushPlan) read(dir, out string) {
	for _, line := range strings.Split(out, "\n") {
		field := strings.SplitN(line, "|", 3)
		if len(field) != 3 || len(field[0]) != 11 {
			continue
		}
		code, name := field[0], "./"+filepath.Join(dir, field[2])
		size, _ := strconv.ParseInt(field[1], 10, 64)
		isNew := code[2:] == "+++++++++"
		switch {
		case strings.HasPrefix(code, "*deleting"):
			p.changed = append(p.changed, name)
		case code[0] != '>' && code[0] != 'c': // only a date: nothing is replaced
		case isNew && code[1] == 'd':
			p.addedDirs = append(p.addedDirs, name)
		case isNew:
			p.added, p.size = append(p.added, name), p.size+size
		default:
			p.changed, p.size = append(p.changed, name), p.size+size
		}
	}
}

// wpPushHtaccess is the .htaccess the live site gets: the copy's rules with the live site's own
// blocks of the panel. A password set on the copy must not lock the live site.
func wpPushHtaccess(from, live string) (string, error) {
	split := func(text string) (rules, blocks []string, err error) {
		end := ""
		for _, line := range strings.Split(text, "\n") {
			t := strings.TrimSpace(line)
			if name, begins := strings.CutPrefix(t, "# BEGIN OTONO "); begins && end == "" {
				end = "# END OTONO " + name
			}
			if end == "" {
				rules = append(rules, line)
				continue
			}
			blocks = append(blocks, line)
			if t == end {
				end = ""
			}
		}
		if end != "" {
			err = fmt.Errorf("the line %q is missing from an .htaccess file: put it back below the panel's lines", end)
		}
		return rules, blocks, err
	}
	rules, _, err := split(from)
	if err != nil {
		return "", err
	}
	_, blocks, err := split(live)
	if err != nil {
		return "", err
	}
	text := strings.TrimRight(strings.Join(rules, "\n"), "\n") + "\n"
	if len(blocks) > 0 {
		text += strings.Join(blocks, "\n") + "\n"
	}
	return text, nil
}

// wpPushReadable opens the new and replaced files to the web server: they have the account's own
// group instead of the web server's. The home is closed to other accounts (secureHome). A file that
// its group may not read stays closed. $1 is the safety copy, $2 the live site.
const wpPushReadable = `
cd -- "$2" || exit 1
cat "$1/changed" "$1/added" "$1/added-dirs" | xargs -0 -r /bin/sh -c 'find "$@" -maxdepth 0 -gid "$(id -g)" "(" -type f -perm -g+r -o -type d -perm -g+x ")" -exec chmod o+rX {} + 2>/dev/null; exit 0' sh
`

// wpPushRestore puts the files back; the arguments are those of wpPushReadable.
// What the push brought goes first: an account at its disk limit has no room for both.
const wpPushRestore = `set -e
cd -- "$2"
rm -f -- "$1/push.sql"
xargs -0 -r rm -f -- < "$1/added"
/usr/bin/rsync -rlpt --omit-dir-times --from0 --files-from="$1/changed" "$1/files/" ./
sort -z -r "$1/added-dirs" | xargs -0 -r rmdir -- 2>/dev/null || true
` + wpPushReadable

// wpPushLinks prints the first link below $2 that leads out of $1 or has a full path: it would lead
// from the live site back to the copy. $3 is how deep to look, or empty.
const wpPushLinks = `root=$(readlink -f -- "$1") || exit 1
find "$2" ${3:+-maxdepth "$3"} -type l -print0 | while IFS= read -r -d "" l; do
	case "$(readlink -- "$l")" in /*) echo "$l"; break ;; esac
	case "$(readlink -m -- "$l")/" in "$root"/*) ;; *) echo "$l"; break ;; esac
done`

// wpPushSite is what wpScript's "push" action says of a site.
type wpPushSite struct {
	DB      string            `json:"db"`
	Prefix  string            `json:"prefix"`
	Uploads string            `json:"uploads"`
	Keep    map[string]string `json:"keep"` // the options that stay the live site's own
	Tables  []struct {
		Name  string `json:"name"`
		Bytes int64  `json:"bytes"`
	} `json:"tables"`
}

func (p wpPushSite) url() string { return strings.TrimRight(p.Keep["siteurl"], "/") }

func (p wpPushSite) tables() (names []string, size int64, err error) {
	for _, t := range p.Tables {
		if !wpTableRE.MatchString(t.Name) {
			return nil, 0, errors.New("a table of the database has an unusual name")
		}
		names, size = append(names, t.Name), size+t.Bytes
	}
	if len(names) == 0 {
		return nil, 0, errors.New("the tables of the database could not be read")
	}
	return names, size, nil
}

// neighbour is the table prefix of another site in the same database, when this site's prefix is the
// beginning of it (wp_ and wp_shop_), or "". By their names nobody can tell the tables of the two
// apart, and the copy brought old ones of the other site along.
func (p wpPushSite) neighbour() string {
	have := map[string]bool{}
	for _, t := range p.Tables {
		have[t.Name] = true
	}
	for name := range have {
		if other, ok := strings.CutSuffix(name, "options"); ok && len(other) > len(p.Prefix) && have[other+"posts"] {
			return other
		}
	}
	return ""
}

// wpPushCheck compares the two sites. A push into the copy's own database would destroy both.
func wpPushCheck(from, live wpPushSite, database bool) error {
	for _, address := range []string{from.url(), live.url()} {
		if !strings.HasPrefix(address, "http://") && !strings.HasPrefix(address, "https://") {
			return errors.New("the site address could not be read")
		}
	}
	switch {
	case from.DB == "" || live.DB == "" || from.DB == live.DB:
		return errors.New("the copy uses the database of the live site")
	case from.url() == live.url():
		return errors.New("the copy and the live site have the same address")
	case database && from.Prefix != live.Prefix:
		return errors.New("the two sites use different table prefixes in wp-config.php")
	}
	if other := from.neighbour() + live.neighbour(); database && other != "" {
		return fmt.Errorf("the database also holds another WordPress site (tables %s...), which the push would overwrite: push the files only", wpText(other, 60))
	}
	return nil
}

// wpPushDrops are the last lines of the live site's dump: they delete the tables only the push brings.
func wpPushDrops(live, from []string) string {
	have := map[string]bool{}
	for _, name := range live {
		have[name] = true
	}
	text := "\nSET FOREIGN_KEY_CHECKS=0;\n"
	for _, name := range from {
		if !have[name] {
			text += "DROP TABLE IF EXISTS `" + name + "`;\n"
		}
	}
	return text
}

// wpURLFolder is the folder of an address, as WordPress writes it into .htaccess.
func wpURLFolder(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return "/"
	}
	return strings.TrimSuffix(u.Path, "/") + "/"
}

// pushDir is where the safety copy of this site is. No folder name the panel takes has a "+".
func (s wpSite) pushDir() string {
	return filepath.Join(s.home, wpPushFolder, strings.ReplaceAll(strings.TrimPrefix(s.path, s.home+"/"), "/", "+"))
}

// newPushDir is where the next one grows. No path has an empty part, so "++" is no other site's.
func (s wpSite) newPushDir() string { return s.pushDir() + "++new" }

// pushUnfinished: the last push stopped half way, and only its safety copy holds the whole site.
func (s wpSite) pushUnfinished() bool { return fileExists(s.pushDir() + "/unfinished") }

// pushedAt is the time of the push that can be undone, or "".
func (s wpSite) pushedAt() string {
	info, err := os.Lstat(s.pushDir())
	if err != nil || !info.IsDir() {
		return ""
	}
	return info.ModTime().UTC().Format(time.RFC3339)
}

// run is one command of a push, as the account user.
func (s wpSite) run(what, stdin string, args ...string) error {
	out, err := userRun(s.username, s.home, wpPushStep, stdin, s.env(), args...)
	if errors.Is(err, errRunTimeout) {
		return fmt.Errorf("%s: %w", what, err)
	}
	if err != nil {
		return fmt.Errorf("%s: %s", what, wpText(lastLines(out, 3), 400))
	}
	return nil
}

func (s wpSite) removeTree(dir string) { _ = s.run("safety copy", "", "/usr/bin/rm", "-rf", "--", dir) }

// dump writes tables of the site's database to file, and load runs such a file in it. Both use the
// site's own login, which WP-CLI hands to the client in the environment.
func (s wpSite) dump(database, file string, tables []string) error {
	server, err := serverOf(database)
	if err != nil {
		return err
	}
	args := append([]string{"db", "export", "-", "--tables=" + strings.Join(tables, ",")}, server.tlsArgs()...)
	return s.run("copy of the database", "", append([]string{"/bin/bash", "-c", `out=$1; shift; exec "$@" > "$out"`, "bash", file}, s.command(false, args...)...)...)
}

func (s wpSite) load(file string) error {
	// "config get" does not start WordPress: half a database must not stop the restore.
	name, err := s.wp(false, 30*time.Second, "config", "get", "DB_NAME")
	if err != nil {
		return fmt.Errorf("site database: %w", err)
	}
	server, err := serverOf(strings.TrimSpace(lastLines(name, 1)))
	if err != nil {
		return err
	}
	args := append([]string{"db", "import", "-"}, server.tlsArgs()...)
	return s.run("loading the database", "", append([]string{"/bin/bash", "-c", `in=$1; shift; exec "$@" < "$in"`, "bash", file}, s.command(false, args...)...)...)
}

// dropCaches empties what the site remembers of its old state.
func (s wpSite) dropCaches() error {
	if _, err := s.wp(false, time.Minute, "cache", "flush"); err != nil {
		return fmt.Errorf("object cache: %w", err)
	}
	content, err := s.folderConstant("WP_CONTENT_DIR")
	if err != nil {
		return err
	}
	if content == "" {
		content = "wp-content"
	}
	dir := filepath.Join(s.path, content, "cache")
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return nil
	}
	return s.run("page cache", "", "/usr/bin/find", dir, "-mindepth", "1", "-delete")
}

// restorePush puts back what the safety copy holds.
func (s wpSite) restorePush() error {
	safe := s.pushDir()
	if fileExists(safe + "/changed") {
		if err := s.run("files", "", "/bin/bash", "-c", wpPushRestore, "bash", safe, s.path); err != nil {
			return err
		}
	}
	if fileExists(safe + "/database.sql") {
		if err := s.load(safe + "/database.sql"); err != nil {
			return err
		}
	}
	return s.dropCaches()
}

// wordpressPush is the "wordpress.push" operation: the copy in path goes over the live site in
// target (what: files, database or both). With what "undo" the last push over the site in path is
// taken back.
func wordpressPush(payload map[string]any) (result map[string]any, err error) {
	what := str(payload, "what")
	if what != "files" && what != "database" && what != "both" && what != "undo" {
		return nil, errors.New("choose files, database or both")
	}
	from, err := wpSiteOf(payload)
	if err != nil {
		return nil, err
	}
	live := from
	if what != "undo" {
		if live, err = wpSiteOf(map[string]any{"username": payload["username"], "homeDir": payload["homeDir"], "path": payload["target"], "phpVersion": payload["targetPhpVersion"], "engine": payload["targetEngine"]}); err != nil {
			return nil, fmt.Errorf("live site: %w", err)
		}
		if live.path == from.path || strings.HasPrefix(live.path, from.path+"/") {
			return nil, errors.New("the live site must be another site, and not inside the copy")
		}
	}
	unlock, err := lockAccount(live.username)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if what == "undo" && live.pushedAt() == "" {
		return nil, errors.New("there is no push to undo on this site")
	}
	if what != "undo" && live.pushUnfinished() {
		return nil, errors.New("the last push to this site stopped half way: use \"Undo last push\" on the live site first")
	}
	halfway := false // the live site is neither old nor new: visitors must not see it
	// Off at the end also when it was on before: after an interrupted push nobody can tell whose it is.
	defer func() {
		if halfway {
			return
		}
		if off := live.setMaintenance(false); off != nil {
			if err == nil {
				err = errors.New("the work is done")
			}
			err = fmt.Errorf("%w; the site is still in maintenance mode (%v)", err, off)
		}
	}()
	if err := live.setMaintenance(true); err != nil {
		return nil, err
	}
	done := map[string]any{"ok": true}
	if what == "undo" {
		jobStep(payload, "putting the site back")
		if err := live.restorePush(); err != nil {
			halfway = true
			return nil, fmt.Errorf("%w. The safety copy is kept and the site stays in maintenance mode: try again", err)
		}
		live.removeTree(live.pushDir())
		return done, nil
	}
	changed, err := live.push(payload, from, what != "database", what != "files")
	if err == nil {
		return done, nil
	}
	if !changed {
		return nil, fmt.Errorf("%w. Nothing was changed on the live site", err)
	}
	jobStep(payload, "the push failed, putting the live site back")
	if back := live.restorePush(); back != nil {
		halfway = true
		return nil, fmt.Errorf("%w. Putting the live site back failed too (%v). It stays in maintenance mode. Its safety copy is in ~/%s: use \"Undo last push\"", err, back, strings.TrimPrefix(live.pushDir(), live.home+"/"))
	}
	live.removeTree(live.pushDir()) // an undo later would take newer work away
	return nil, fmt.Errorf("%w. The live site was put back from the safety copy", err)
}

// push checks both sites, makes the safety copy and then changes the live site s. changed says
// whether that last part began.
func (s wpSite) push(payload map[string]any, from wpSite, files, database bool) (changed bool, err error) {
	folders, err := s.pushFolders(from)
	if err != nil {
		return false, err
	}
	var source, own wpPushSite // the script refuses a multisite
	if err := from.script(time.Minute, map[string]any{"action": "push"}, &source); err != nil {
		return false, fmt.Errorf("copy: %w", err)
	}
	if err := s.script(time.Minute, map[string]any{"action": "push"}, &own); err != nil {
		return false, fmt.Errorf("live site: %w", err)
	}
	if err := wpPushCheck(source, own, database); err != nil {
		return false, err
	}

	// The new safety copy grows beside the last one, and replaces it when it is whole.
	base, safe := filepath.Join(s.home, wpPushFolder), s.newPushDir()
	const prepare = `if [ -L "$1" ]; then echo "$1 is a link"; exit 1; fi; mkdir -p -- "$1" && chmod 0700 -- "$1" && rm -rf -- "$2" && mkdir -p -- "$2/files"`
	if err := s.run("safety copy", "", "/bin/bash", "-c", prepare, "bash", base, safe); err != nil {
		return false, err
	}
	defer func() {
		if !changed {
			s.removeTree(s.newPushDir())
		}
	}()
	write := func(name, text string) error {
		return s.run("safety copy", text, "/bin/bash", "-c", `cat >> "$1"`, "bash", filepath.Join(safe, name))
	}

	need, load := int64(0), int64(0)
	var parts []wpPushPart
	var plan wpPushPlan
	var rules string
	if files {
		jobStep(payload, "comparing the files")
		uploads, inside := strings.CutPrefix(filepath.Clean(own.Uploads), s.path+"/")
		if !inside {
			uploads = "" // the push does not reach it
		}
		parts = wpPushParts(folders, uploads)
		if err := s.checkParts(from, parts); err != nil {
			return false, err
		}
		if err := s.planPush(from, parts, &plan); err != nil {
			return false, err
		}
		if rules, err = s.planHtaccess(from, &plan); err != nil {
			return false, err
		}
		need = plan.size
		for _, name := range plan.changed {
			if info, err := os.Lstat(filepath.Join(s.path, name)); err == nil && info.Mode().IsRegular() {
				need += info.Size()
			}
		}
	}
	var tables, ownTables []string
	if database {
		var ownSize int64
		if tables, load, err = source.tables(); err != nil {
			return false, fmt.Errorf("copy: %w", err)
		}
		if ownTables, ownSize, err = own.tables(); err != nil {
			return false, fmt.Errorf("live site: %w", err)
		}
		need += load + ownSize // both dumps
	}
	room := []diskNeed{{s.home, need}}
	server, err := serverOf(own.DB)
	if err != nil {
		return false, err
	}
	if server == nil {
		room = append(room, diskNeed{"/var/lib/mysql", load})
	}
	if err := diskFits(room); err != nil {
		return false, err
	}

	jobStep(payload, "making the safety copy of the live site")
	if files {
		for name, names := range map[string][]string{"changed": plan.changed, "added": plan.added, "added-dirs": plan.addedDirs} {
			list := strings.Join(names, "\x00")
			if list != "" {
				list += "\x00"
			}
			if err := write(name, list); err != nil {
				return false, err
			}
		}
		if err := s.run("safety copy of the files", "", "/usr/bin/rsync", "-a", "--from0", "--files-from="+safe+"/changed", s.path+"/", safe+"/files/"); err != nil {
			return false, err
		}
	}
	if database {
		if err := s.dump(own.DB, safe+"/database.sql", ownTables); err != nil {
			return false, err
		}
		if err := write("database.sql", wpPushDrops(ownTables, tables)); err != nil {
			return false, err
		}
		// To a file first: a dump that breaks off must not reach the live database.
		if err := from.dump(source.DB, safe+"/push.sql", tables); err != nil {
			return false, err
		}
	}
	if err := write("unfinished", ""); err != nil {
		return false, err
	}
	if err := s.run("safety copy", "", "/bin/bash", "-c", `rm -rf -- "$2" && mv -T -- "$1" "$2"`, "bash", safe, s.pushDir()); err != nil {
		return false, err
	}
	safe = s.pushDir()

	// From here on the live site changes.
	if files {
		jobStep(payload, "copying the files to the live site")
		if err := s.pushFiles(from, parts, safe); err != nil {
			return true, err
		}
		if rules != "" {
			file := filepath.Join(s.path, ".htaccess")
			if err := userWrite(s.username, file, rules, "0644"); err != nil {
				return true, err
			}
			if err := s.run("rewrite rules", wpRewriteScript, s.php, "--", file, wpURLFolder(source.url()), wpURLFolder(own.url())); err != nil {
				return true, err
			}
		}
	}
	if database {
		jobStep(payload, "loading the database into the live site")
		if err := s.load(safe + "/push.sql"); err != nil {
			return true, err
		}
		jobStep(payload, "changing the addresses")
		escaped := strings.NewReplacer("/", `\/`) // as page builders store them, in JSON
		for _, pair := range [][2]string{{source.url(), own.url()}, {escaped.Replace(source.url()), escaped.Replace(own.url())}} {
			if _, err := s.wp(false, wpPushStep, "search-replace", pair[0], pair[1], "--all-tables-with-prefix", "--skip-columns=guid", "--quiet"); err != nil {
				return true, fmt.Errorf("address change: %w", err)
			}
		}
		// Before the options are written: WordPress skips a write when an old cached value equals it.
		if err := s.dropCaches(); err != nil {
			return true, err
		}
		if err := s.script(time.Minute, map[string]any{"action": "pushed", "keep": own.Keep}, &struct{}{}); err != nil {
			return true, fmt.Errorf("the live site's own settings: %w", err)
		}
		if _, err := s.wp(false, 10*time.Minute, "core", "update-db"); err != nil { // the live site may have a newer WordPress
			return true, fmt.Errorf("database update: %w", err)
		}
	}
	if err := s.dropCaches(); err != nil {
		return true, err
	}
	var now wpPushSite
	if err := s.script(time.Minute, map[string]any{"action": "push"}, &now); err != nil {
		return true, fmt.Errorf("the site does not work after the push: %w", err)
	}
	for _, name := range []string{"siteurl", "home", "blog_public"} {
		if now.Keep[name] != own.Keep[name] {
			return true, fmt.Errorf("the live site did not keep its own setting %s", name)
		}
	}
	return true, s.run("safety copy", "", "/usr/bin/rm", "-f", "--", safe+"/push.sql", safe+"/unfinished")
}

// pushFolders reads the folders that wp-config.php sets, which must be the same in both sites.
func (s wpSite) pushFolders(from wpSite) (map[string]string, error) {
	for _, site := range []wpSite{from, s} {
		if site.config() != filepath.Join(site.path, "wp-config.php") {
			return nil, errors.New("wp-config.php is in the folder above the site: move it into the site's folder first")
		}
	}
	folders := map[string]string{}
	for _, name := range wpFolderConstants {
		folder, err := s.folderConstant(name)
		if err != nil {
			return nil, err
		}
		other, err := from.folderConstant(name)
		if err != nil {
			return nil, err
		}
		if folder != other {
			return nil, fmt.Errorf("the two sites set %s differently in wp-config.php", name)
		}
		folders[name] = folder
	}
	return folders, nil
}

// checkParts marks the parts the copy does not have, and refuses links: what is behind them is not
// only this site's.
func (s wpSite) checkParts(from wpSite, parts []wpPushPart) error {
	for n := range parts {
		dir := parts[n].dir
		if dir == "" {
			if err := s.checkLinks(from, "", "1"); err != nil {
				return err
			}
			continue
		}
		if !appRootRE.MatchString(dir) || strings.Contains(dir, "..") {
			return errors.New("a folder of the site has spaces or special characters in its name")
		}
		for _, root := range []string{from.path, s.path} {
			info, err := os.Lstat(filepath.Join(root, dir))
			if err == nil && !info.IsDir() {
				return fmt.Errorf("%s is a link or a file, not a folder", dir)
			}
			if root == from.path && err != nil {
				parts[n].absent = true
			}
		}
		if parts[n].absent {
			if n == 1 {
				return errors.New("the copy has no content folder")
			}
			continue
		}
		if err := s.checkLinks(from, dir, ""); err != nil {
			return err
		}
	}
	return nil
}

func (s wpSite) checkLinks(from wpSite, dir, depth string) error {
	out, err := userRun(s.username, s.home, wpPushStep, "", nil, "/bin/bash", "-c", wpPushLinks, "bash", from.path, filepath.Join(from.path, dir), depth)
	if err != nil || strings.TrimSpace(out) != "" {
		return fmt.Errorf("the copy has a link that leads out of it or has a full path: %s", wpText(strings.TrimPrefix(lastLines(out, 1), from.path+"/"), 200))
	}
	return nil
}

// planPush asks rsync what the push of the files will change.
func (s wpSite) planPush(from wpSite, parts []wpPushPart, plan *wpPushPlan) error {
	for n, part := range parts {
		if part.absent {
			continue
		}
		out, problems := &cappedBuffer{limit: 64 << 20}, &cappedBuffer{limit: 1 << 16}
		if err := userRunIO(s.username, s.home, wpPushStep, nil, strings.NewReader(""), out, problems, wpPushRsync(parts, n, from.path, s.path, true)...); err != nil {
			return fmt.Errorf("comparing the files: %w: %s", err, wpText(lastLines(problems.String(), 3), 400))
		}
		if len(out.buf) >= out.limit { // the rest was dropped
			return errors.New("the site has too many files for a push")
		}
		plan.read(part.dir, out.String())
	}
	// A file where the other site has a folder: the restore could not put that back.
	for _, names := range [][]string{plan.added, plan.addedDirs} {
		for _, name := range names {
			if _, err := os.Lstat(filepath.Join(s.path, name)); err == nil {
				return fmt.Errorf("%s is a folder in one site and a file in the other", wpText(strings.TrimPrefix(name, "./"), 200))
			}
		}
	}
	return nil
}

// planHtaccess is the new .htaccess of the live site, or "" when it stays.
func (s wpSite) planHtaccess(from wpSite, plan *wpPushPlan) (string, error) {
	theirs, err := userRead(s.username, filepath.Join(from.path, ".htaccess"))
	if err != nil || theirs == nil {
		return "", err
	}
	mine, err := userRead(s.username, filepath.Join(s.path, ".htaccess"))
	if err != nil || string(mine) == string(theirs) {
		return "", err
	}
	if mine == nil {
		plan.added = append(plan.added, "./.htaccess")
	} else {
		plan.changed = append(plan.changed, "./.htaccess")
	}
	return wpPushHtaccess(string(theirs), string(mine))
}

func (s wpSite) pushFiles(from wpSite, parts []wpPushPart, safe string) error {
	for n, part := range parts {
		if part.absent {
			continue
		}
		if err := s.run("copying the files", "", wpPushRsync(parts, n, from.path, s.path, false)...); err != nil {
			return err
		}
	}
	return s.run("file rights", "", "/bin/bash", "-c", wpPushReadable, "bash", safe, s.path)
}

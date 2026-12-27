package main

// Two parts of a cPanel account that only show in its restored home: the mail of the account itself
// (~/mail/cur, beside the mailboxes in ~/mail/<domain>/), and the folders outside a document root that
// a site's PHP loads code from. Both are read and changed as the account user.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// cpAccountName is the account's name on the old server: the file in cp/. An import may give the
// account another one.
func cpAccountName(source, username string) string {
	entries, _ := os.ReadDir(filepath.Join(source, "cp"))
	name := ""
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !usernameRE.MatchString(entry.Name()) {
			continue
		}
		if entry.Name() == username {
			return username
		}
		if name == "" {
			name = entry.Name()
		}
	}
	if name == "" {
		return username
	}
	return name
}

// cpAccountMailScript finds the mail folders of the account itself: ~/mail and its ".Folder" folders.
// cPanel also keeps links there to the mailboxes (".box@domain_tld"), which are not followed. With a
// target ($2) the messages move there; -n never writes over one. It prints how many messages are in
// ~/mail at the end.
const cpAccountMailScript = `cd "$1" || exit 1
for d in . .[!.]*; do
	[ ! -L "$d" ] && [ -d "$d/cur" ] && [ ! -L "$d/cur" ] && [ "$d" != .mailbox_format.cpanel ] || continue
	if [ -n "$2" ]; then
		to=$2; [ "$d" = . ] || to=$2/$d
		mkdir -p -m 0750 -- "$to" && mkdir -p -m 0750 -- "$to/cur" "$to/new" "$to/tmp"
		for s in cur new; do
			[ ! -d "$d/$s" ] || [ -L "$d/$s" ] || find "$d/$s" -maxdepth 1 -type f -exec mv -n -t "$to/$s" -- {} +
		done
		for f in dovecot-uidlist dovecot-keywords subscriptions maildirfolder; do
			[ ! -f "$d/$f" ] || mv -n -t "$to" -- "$d/$f"
		done
	fi
	for s in cur new; do
		[ ! -d "$d/$s" ] || [ -L "$d/$s" ] || find "$d/$s" -maxdepth 1 -type f -printf x
	done
done 2>/dev/null | wc -c`

// cpAccountMailbox makes a mailbox of the account's own mail: on cPanel the account's name is a mail login
// too, and often takes the mail of every unknown address ("*: account" in va/). Here a login is an address, so
// it becomes <account>@<main domain>, with the password it had. It returns nil when the account has no
// such mail and no forwarder names it. A forwarder of that address keeps a copy in it, like one of any
// mailbox: a catch-all to the account goes through it too, and its mail stayed in the account on cPanel.
func cpAccountMailbox(source, username, home, domain string, domains []string, mailboxes []map[string]any) (box map[string]any, skipped []string) {
	account := cpAccountName(source, username)
	count := func(target string) (int, error) {
		out, err := userRun(username, home, 20*time.Minute, "", nil, "/bin/sh", "-c", cpAccountMailScript, "account-mail", filepath.Join(home, "mail"), target)
		if err != nil {
			return 0, fmt.Errorf("%s", lastLines(out, 1))
		}
		return strconv.Atoi(strings.TrimSpace(out))
	}
	messages := 0
	if info, err := os.Lstat(filepath.Join(home, "mail")); err == nil && info.IsDir() {
		if messages, err = count(""); err != nil {
			return nil, []string{"mail of the cPanel account itself, in ~/mail (" + err.Error() + ")"}
		}
	}
	if messages == 0 && !cpNamesAccount(source, account, domains) {
		return nil, nil
	}
	address := account + "@" + domain
	if !mailboxLocalRE.MatchString(account) {
		return nil, []string{fmt.Sprintf("mail of the cPanel account itself (%d messages, still in ~/mail: %s is no valid address)", messages, address)}
	}
	if slices.ContainsFunc(mailboxes, func(b map[string]any) bool { return str(b, "email") == address }) {
		// Maybe another person's: the account's mail and catch-all do not go there.
		return nil, []string{fmt.Sprintf("mail of the cPanel account itself (%d messages, still in ~/mail: %s is a mailbox of its own)", messages, address)}
	}
	if messages > 0 {
		owner, err := mailOwnerFrom(map[string]any{"username": username, "homeDir": home})
		if err == nil {
			err = mailHomeMkdir(owner, owner.maildir(domain, account))
		}
		left := messages
		if err == nil {
			left, err = count(owner.maildir(domain, account))
		}
		if err != nil {
			skipped = append(skipped, "mail of the cPanel account itself, in part or whole, still in ~/mail ("+err.Error()+")")
		} else if left > 0 {
			skipped = append(skipped, fmt.Sprintf("%d messages of the cPanel account itself (still in ~/mail: they could not be moved to %s, or it has them already)", left, address))
		}
	}
	hash, _ := cpReadSmall(filepath.Join(source, "shadow"))
	if hash = strings.TrimSpace(hash); !cpCryptRE.MatchString(hash) {
		skipped = append(skipped, "password of mailbox "+address+" (no usable hash: set a new one)")
		hash = ""
	}
	return map[string]any{"email": address, "passwordHash": hash, "quotaMb": int64(0)}, skipped
}

// cpNamesAccount reports whether a forwarder or catch-all of the domains delivers to the account itself.
func cpNamesAccount(source, account string, domains []string) bool {
	for _, domain := range domains {
		text, _ := cpReadSmall(filepath.Join(source, "va", domain))
		for _, line := range strings.Split(text, "\n") {
			_, value, _ := strings.Cut(line, ":")
			for _, dest := range strings.Split(value, ",") {
				if strings.EqualFold(strings.TrimSpace(dest), account) {
					return true
				}
			}
		}
	}
	return false
}

var (
	// __DIR__ . '/x', dirname(__FILE__) . '/x'
	cpPHPDirRE = regexp.MustCompile(`(?:__DIR__|dirname\(\s*__FILE__\s*\))\s*\.\s*(?:'([^'\n]*)'|"([^"$\n]*)")`)
	// dirname(__DIR__) . '/x', dirname(__DIR__, 2) . '/x', dirname(dirname(__FILE__)) . '/x'
	cpPHPUpRE = regexp.MustCompile(`dirname\(\s*(?:__DIR__|dirname\(\s*__FILE__\s*\))\s*(?:,\s*([1-9])\s*)?\)\s*\.\s*(?:'([^'\n]*)'|"([^"$\n]*)")`)
	// '../x', '/home/user/x'
	cpPHPPathRE = regexp.MustCompile(`['"]((?:\.\./|/home)[^'"$\n]*)['"]`)
)

// cpPathsInPHP lists the paths a PHP file in folder dir names: from its own folder, or whole.
func cpPathsInPHP(code, dir string) (paths []string) {
	for _, m := range cpPHPDirRE.FindAllStringSubmatch(code, -1) {
		paths = append(paths, filepath.Join(dir, m[1]+m[2]))
	}
	for _, m := range cpPHPUpRE.FindAllStringSubmatch(code, -1) {
		up, _ := strconv.Atoi(m[1])
		base := dir
		for range max(up, 1) {
			base = filepath.Dir(base)
		}
		paths = append(paths, filepath.Join(base, m[2]+m[3]))
	}
	for _, m := range cpPHPPathRE.FindAllStringSubmatch(code, -1) {
		if strings.HasPrefix(m[1], "/") {
			paths = append(paths, filepath.Clean(m[1]))
		} else {
			paths = append(paths, filepath.Join(dir, m[1]))
		}
	}
	return paths
}

// cpPHPFolder is the folder PHP must be able to read for a site at root to load the file at path, "" when
// it can already or path is outside the home. An app around its document root (~/app/public with
// ~/app/vendor) needs the app's folder; one elsewhere (~/public_html with ~/laravel/vendor) the
// folder at the top of the home.
func cpPHPFolder(path, home, root string) string {
	if path == root || strings.HasPrefix(path, root+"/") || !strings.HasPrefix(path, home+"/") {
		return ""
	}
	common := filepath.Dir(root)
	for common != home && !strings.HasPrefix(path, common+"/") {
		common = filepath.Dir(common)
		if len(common) < len(home) { // a document root outside the home
			return ""
		}
	}
	if common == home {
		top, _, _ := strings.Cut(strings.TrimPrefix(path, home+"/"), "/")
		common = filepath.Join(home, top)
	}
	if common == filepath.Join(home, "tmp") {
		return ""
	}
	return common
}

// cpPHPFolders returns the folders outside a site's document root that its index.php loads code from, such
// as ~/laravel. cPanel does not limit PHP to the site; here open_basedir does (php_site.go), so
// without them the site answers 500.
// shortcut: only index.php is read; follow the files it loads when an app is found that needs more.
func cpPHPFolders(username, home, domain, root string) (folders, skipped []string) {
	code, err := userRead(username, filepath.Join(root, "index.php"))
	if err != nil || len(code) == 0 {
		return nil, nil
	}
	for _, path := range cpPathsInPHP(string(code), root) {
		folder := cpPHPFolder(path, home, root)
		if folder == "" || slices.Contains(folders, folder) {
			continue
		}
		if _, err := os.Lstat(folder); os.IsNotExist(err) {
			continue
		}
		_, err := phpSitePath(folder, home, false)
		// phpSiteLabelDirs labels the folder for PHP: pipe scripts (~/bin) and mail filters need their own
		// label, and PHP must not write what mail runs. ~/ssl has private keys.
		top, _, _ := strings.Cut(strings.TrimPrefix(folder, home+"/"), "/")
		if err == nil && slices.Contains([]string{"bin", "logs", "sieve", "ssl"}, top) {
			err = fmt.Errorf("~/%s cannot be used", top)
		}
		if err == nil {
			var dir *os.File
			if dir, err = openDirNoFollow(home, folder); err == nil {
				dir.Close()
			}
		}
		if err != nil || len(folders) == 10 {
			note := fmt.Sprintf("access of %s's PHP to %q (outside its document root: move it, or allow its folder in the site's PHP settings)", domain, strings.TrimPrefix(folder, home+"/"))
			if !slices.Contains(skipped, note) {
				skipped = append(skipped, note)
			}
			continue
		}
		folders = append(folders, folder)
	}
	return folders, skipped
}

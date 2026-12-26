package main

// Files keep their SELinux label when they are moved. One that comes from the home folder into a
// document root (unpacked in ~ and moved, or cp -a) still has the label of the home, which the web
// server may not read: it answers 403 although owner and mode are right.

import (
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"otonopanel/v3/internal/layout"
)

const webFileType = "httpd_sys_rw_content_t"

func selinuxType(path string) string {
	buf := make([]byte, 256)
	n, err := unix.Lgetxattr(path, "security.selinux", buf)
	if err != nil {
		return ""
	}
	parts := strings.Split(strings.TrimRight(string(buf[:n]), "\x00"), ":")
	if len(parts) < 3 {
		return ""
	}
	return parts[2]
}

// webLabelMoved gives what was moved or copied into a web folder that folder's label, as the user.
func webLabelMoved(username, home, path string) {
	if selinuxType(filepath.Dir(path)) == webFileType {
		webLabelCommand(username, home, "/usr/bin/chcon", "-R", "-P", "-h", "-t", webFileType, "--", path)
	}
}

func webLabelCommand(username, home string, args ...string) {
	if out, err := userRun(username, home, 10*time.Minute, "", nil, args...); err != nil {
		log.Printf("web labels of %s: %s", username, lastLines(out, 2))
	}
}

// webLabelFind relabels what still has the label of a home folder in roots and depth levels below them. All
// of it runs as the user, in one command: root would follow a link the user puts there into other homes.
func webLabelFind(roots []string, depth string) []string {
	args := append([]string{"/usr/bin/find", "-P"}, roots...)
	return append(args, "-maxdepth", depth, "-context", "*:user_home_t:*", "-prune",
		"-exec", "/usr/bin/chcon", "-R", "-P", "-h", "-t", webFileType, "--", "{}", "+")
}

// webLabelLoop repairs the document roots after a move in a shell or over SFTP: every five minutes the
// roots something was put into (their time changed), every hour all of them.
// shortcut: the document root and three levels below it; a file moved deeper keeps its label until the
// site's next apply. Watch the folders when that turns up.
func webLabelLoop() {
	last := time.Now()
	for round := 1; ; round++ {
		time.Sleep(5 * time.Minute)
		now := time.Now()
		for username, roots := range webRoots() {
			if round%12 != 0 {
				roots = slices.DeleteFunc(roots, func(root string) bool {
					info, err := os.Lstat(root)
					return err != nil || info.ModTime().Before(last)
				})
			}
			if account, _, err := panelUser(username); err == nil && len(roots) > 0 {
				webLabelCommand(username, account.HomeDir, webLabelFind(roots, "3")...)
			}
		}
		last = now
	}
}

// webRoots lists the document roots of every account.
func webRoots() map[string][]string {
	files, _ := filepath.Glob("/etc/otono/accounts/*/site-*.conf")
	found := map[string][]string{}
	for _, file := range files {
		site, err := layout.ReadKV(file)
		if err != nil {
			continue
		}
		username := filepath.Base(filepath.Dir(file))
		if account, _, err := panelUser(username); err == nil && strings.HasPrefix(site["document_root"], filepath.Clean(account.HomeDir)+"/") {
			found[username] = append(found[username], site["document_root"])
		}
	}
	return found
}

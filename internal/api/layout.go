package api

import (
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"otonopanel/v3/internal/layout"
)

// systemLayout: GET /api/system/layout. Shows the panel's directories on this server,
// whether they exist, and the config files of the first account as a sample.
func (s *Server) systemLayout(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	paths := layout.Default()
	dirs := []map[string]any{}
	for _, entry := range []struct{ Name, Path string }{
		{"configuration", paths.Etc},
		{"accounts", paths.Accounts},
		{"nodes", paths.Nodes},
		{"certificates", paths.SSL},
		{"runtime", paths.Run},
		{"state", paths.State},
		{"logs", paths.Logs},
		{"backups", paths.Backups},
		{"mail", paths.Mail},
	} {
		info, err := os.Stat(entry.Path)
		item := map[string]any{"name": entry.Name, "path": entry.Path, "exists": err == nil}
		if err == nil {
			item["mode"] = info.Mode().Perm().String()
			item["modified"] = info.ModTime()
		}
		dirs = append(dirs, item)
	}
	accountDirs := []string{}
	if entries, err := os.ReadDir(paths.Accounts); err == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				accountDirs = append(accountDirs, entry.Name())
			}
		}
	}
	sort.Strings(accountDirs)
	files := []map[string]any{}
	if len(accountDirs) > 0 {
		dir := filepath.Join(paths.Accounts, accountDirs[0])
		if entries, err := os.ReadDir(dir); err == nil {
			for _, entry := range entries {
				if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".conf") {
					continue
				}
				info, _ := entry.Info()
				files = append(files, map[string]any{"name": entry.Name(), "account": accountDirs[0], "mode": info.Mode().Perm().String(), "size": info.Size()})
			}
		}
	}
	writeJSON(w, 200, map[string]any{
		"root": paths.Etc, "directories": dirs, "accounts": accountDirs, "sampleFiles": files,
		"separation": "otonod is unprivileged and owns MariaDB; otono-agent is root and owns /etc/otono flat files.",
	})
}

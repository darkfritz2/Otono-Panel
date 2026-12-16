package api

import (
	"database/sql"
	"fmt"
	"net/http"

	"otonopanel/v3/internal/security"
)

// limitFields are the per-account limit columns (accounts.lim_*, NULL = the package's
// value) with their package column, JSON name and allowed range. 0 is "no limit" for every
// one but entry processes, as on the package.
var limitFields = []struct {
	column, pkg, json string
	min, max          int
}{
	{"lim_cpu_pct", "lve_cpu_pct", "cpuPct", 0, 6400},
	{"lim_memory_mb", "lve_memory_mb", "memoryMb", 0, 1048576},
	{"lim_entry_processes", "entry_processes", "entryProcesses", 1, 200},
	{"lim_max_processes", "max_processes", "maxProcesses", 0, 100000},
	{"lim_io_mbps", "lve_io_mbps", "ioMbps", 0, 100000},
	{"lim_iops", "lve_iops", "iops", 0, 1000000},
}

// isolationAccounts lists every account that is not terminated with its package's limits,
// its own (null = the package's) (admin).
func (s *Server) isolationAccounts(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	query := "SELECT a.id,a.username,a.domain,a.status,p.name"
	for _, f := range limitFields {
		query += ",p." + f.pkg + ",a." + f.column
	}
	rows, err := s.Store.DB.Query(query + " FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.status<>'terminated' ORDER BY a.username")
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var username, domain, status, pkg string
		pkgValues := make([]int, len(limitFields))
		own := make([]sql.NullInt64, len(limitFields))
		dest := []any{&id, &username, &domain, &status, &pkg}
		for i := range limitFields {
			dest = append(dest, &pkgValues[i], &own[i])
		}
		if rows.Scan(dest...) != nil {
			continue
		}
		pkgMap, ownMap := map[string]any{}, map[string]any{}
		for i, f := range limitFields {
			pkgMap[f.json] = pkgValues[i]
			ownMap[f.json] = nil
			if own[i].Valid {
				ownMap[f.json] = own[i].Int64
			}
		}
		items = append(items, map[string]any{"id": id, "username": username, "domain": domain, "status": status, "package": pkg, "packageLimits": pkgMap, "limits": ownMap})
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

// saveAccountLimits stores one account's own limits (null = the package's), then applies
// them through an account.resources job (sites again when the entry processes change).
// The SSH jail is on the Shell access page, not here.
func (s *Server) saveAccountLimits(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	var body struct {
		Limits map[string]*int `json:"limits"`
	}
	if !decode(w, r, &body) {
		return
	}
	var oldEntry sql.NullInt64
	if err := s.Store.DB.QueryRow(`SELECT lim_entry_processes FROM accounts WHERE id=? AND status<>'terminated'`, id).
		Scan(&oldEntry); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	set := ""
	args := []any{}
	audit := map[string]any{}
	entryChanged := false
	for _, f := range limitFields {
		v := body.Limits[f.json]
		if v != nil && (*v < f.min || *v > f.max) {
			writeError(w, 400, "validation_failed", fmt.Sprintf("%s must be %d to %d", f.json, f.min, f.max))
			return
		}
		set += "," + f.column + "=?" // column names are the constants above
		if v == nil {
			args = append(args, nil)
		} else {
			args = append(args, *v)
		}
		audit[f.json] = v
		if f.json == "entryProcesses" {
			entryChanged = (v == nil) != !oldEntry.Valid || (v != nil && int64(*v) != oldEntry.Int64)
		}
	}
	args = append(args, id)
	if _, err := s.Store.DB.Exec("UPDATE accounts SET "+set[1:]+" WHERE id=?", args...); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if _, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('account.resources','queued',?)`, fmt.Sprintf(`{"accountId":%d,"sites":%t}`, id, entryChanged)); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.limits", "account", security.Itoa(id), audit)
	writeJSON(w, 200, map[string]any{"ok": true, "sitesReapplied": entryChanged})
}

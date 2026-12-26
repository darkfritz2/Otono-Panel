package api

import (
	"database/sql"
	"fmt"
	"net/http"

	"otonopanel/v3/internal/security"
)

// limitFields are the per-account limit columns (accounts.lim_*, NULL = the
// default of account_limit_defaults, else the package's value) with their package column, JSON name and allowed range. 0 is "no limit" for every
// one but entry processes, as on the package. The mail limit may be NULL on the package too: the
// server-wide number of the SMTP checks then holds.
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
	{"lim_mail_per_hour", "mail_per_hour", "mailPerHour", 0, mailPerHourMax},
}

// mailPerHourMax is the agent's bound too (accountResources).
const mailPerHourMax = 1000000

// isolationAccounts lists every account that is not terminated with its package's limits,
// its own (null = not set), and the defaults of accounts without their own (admin).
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
		pkgValues := make([]*int, len(limitFields))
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
	defaults, err := s.limitDefaults()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "defaults": defaults})
}

// limitDefaults returns the limits of accounts without their own value (null = the package's).
func (s *Server) limitDefaults() (map[string]any, error) {
	columns := ""
	values := make([]sql.NullInt64, len(limitFields))
	dest := []any{}
	for i, f := range limitFields {
		columns += "," + f.column
		dest = append(dest, &values[i])
	}
	if err := s.Store.DB.QueryRow("SELECT " + columns[1:] + " FROM account_limit_defaults WHERE id=1").Scan(dest...); err != nil {
		return nil, err
	}
	defaults := map[string]any{}
	for i, f := range limitFields {
		defaults[f.json] = nil
		if values[i].Valid {
			defaults[f.json] = values[i].Int64
		}
	}
	return defaults, nil
}

// readLimits reads the limits from the body (null or missing = not set) and returns them
// as "column=?" assignments with their values. It answers a wrong request itself.
func readLimits(w http.ResponseWriter, r *http.Request) (limits map[string]*int, set string, args []any, ok bool) {
	var body struct {
		Limits map[string]*int `json:"limits"`
	}
	if !decode(w, r, &body) {
		return nil, "", nil, false
	}
	for _, f := range limitFields {
		v := body.Limits[f.json]
		if v != nil && (*v < f.min || *v > f.max) {
			writeError(w, 400, "validation_failed", fmt.Sprintf("%s must be %d to %d", f.json, f.min, f.max))
			return nil, "", nil, false
		}
		set += "," + f.column + "=?" // column names are the constants above
		if v == nil {
			args = append(args, nil)
		} else {
			args = append(args, *v)
		}
	}
	return body.Limits, set[1:], args, true
}

// auditLimits is the audit entry of saved limits: the known fields only, whatever else was sent.
func auditLimits(limits map[string]*int) map[string]any {
	audit := map[string]any{}
	for _, f := range limitFields {
		audit[f.json] = limits[f.json]
	}
	return audit
}

// saveLimitDefaults stores the limits of every account without its own value and queues
// account.resources for the accounts a changed one reaches (admin).
func (s *Server) saveLimitDefaults(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	limits, set, args, ok := readLimits(w, r)
	if !ok {
		return
	}
	// The values and their jobs together: a default that is stored has reached the queue.
	tx, err := s.Store.DB.Begin()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer tx.Rollback()
	reached, entry := "0", "0"
	reachedArgs := []any{}
	var entryArg any
	for i, f := range limitFields {
		changed := "(a." + f.column + " IS NULL AND NOT (d." + f.column + " <=> ?))"
		reached += " OR " + changed
		reachedArgs = append(reachedArgs, args[i])
		if f.json == "entryProcesses" {
			entry, entryArg = changed, args[i]
		}
	}
	// Before the update: it compares with the defaults as they were.
	res, err := tx.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'account.resources','queued',CONCAT('{"accountId":',a.id,',"sites":',IF(`+entry+`,'true','false'),'}')
		FROM accounts a JOIN account_limit_defaults d ON d.id=1 WHERE a.status<>'terminated' AND (`+reached+`)`, append([]any{entryArg}, reachedArgs...)...)
	if err == nil {
		_, err = tx.Exec("UPDATE account_limit_defaults SET "+set+" WHERE id=1", args...)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	accounts, _ := res.RowsAffected()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.limits.default", "account", "", auditLimits(limits))
	writeJSON(w, 200, map[string]any{"ok": true, "accounts": accounts})
}

// saveAccountLimits stores one account's own limits (null = the default's, else the package's), then applies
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
	limits, set, args, ok := readLimits(w, r)
	if !ok {
		return
	}
	var oldEntry sql.NullInt64
	if err := s.Store.DB.QueryRow(`SELECT lim_entry_processes FROM accounts WHERE id=? AND status<>'terminated'`, id).
		Scan(&oldEntry); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	v := limits["entryProcesses"]
	entryChanged := (v == nil) != !oldEntry.Valid || (v != nil && int64(*v) != oldEntry.Int64)
	args = append(args, id)
	if _, err := s.Store.DB.Exec("UPDATE accounts SET "+set+" WHERE id=?", args...); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if _, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('account.resources','queued',?)`, fmt.Sprintf(`{"accountId":%d,"sites":%t}`, id, entryChanged)); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "account.limits", "account", security.Itoa(id), auditLimits(limits))
	writeJSON(w, 200, map[string]any{"ok": true, "sitesReapplied": entryChanged})
}

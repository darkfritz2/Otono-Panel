package api

// Security Center (admin): server hardening switches, the process killer, live resource
// use of accounts, and server-wide account isolation.

import (
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Process names the background process killer may target: a /proc comm value (15 chars max on Linux).
var procNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,15}$`)

const (
	settingProcKillEnabled = "security.prockill.enabled"
	settingProcKillNames   = "security.prockill.names"
)

// procKillSettings reads the process killer switch and its list of process names.
func (s *Server) procKillSettings() (bool, []string) {
	enabled, _ := s.Store.Setting(settingProcKillEnabled, false).(bool)
	names := []string{}
	if raw, ok := s.Store.Setting(settingProcKillNames, []any{}).([]any); ok {
		for _, item := range raw {
			if name, ok := item.(string); ok {
				names = append(names, name)
			}
		}
	}
	return enabled, names
}

// securityCenter shows the server hardening switches: fork bomb protection, compiler
// access, outbound SMTP restriction and the background process killer.
func (s *Server) securityCenter(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	result, ok := s.setting(w, r, "security.center", "security.center", map[string]any{}, false)
	if !ok {
		return
	}
	enabled, names := s.procKillSettings()
	result["processKiller"] = map[string]any{"enabled": enabled, "names": names}
	writeJSON(w, 200, result)
}

// securityCenterAction changes one area: forkbomb, compilers, smtp, process-killer, or
// process-killer-run. The agent validates the values of each area.
func (s *Server) securityCenterAction(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct {
		Enable     bool     `json:"enable"`
		Soft       int      `json:"soft"`
		Hard       int      `json:"hard"`
		Restrict   bool     `json:"restrict"`
		AllowUsers []string `json:"allowUsers"`
		Check      bool     `json:"check"`
		Names      []string `json:"names"`
	}
	if !decode(w, r, &body) {
		return
	}
	area := r.PathValue("area")
	if body.Check && area != "smtp" {
		writeError(w, 400, "invalid_check", "Check mode exists for smtp only")
		return
	}
	var op string
	payload := map[string]any{}
	switch area {
	case "forkbomb":
		op, payload = "security.forkbomb", map[string]any{"enable": body.Enable, "soft": body.Soft, "hard": body.Hard}
	case "compilers":
		if body.AllowUsers == nil {
			body.AllowUsers = []string{}
		}
		op, payload = "security.compilers", map[string]any{"restrict": body.Restrict, "allowUsers": body.AllowUsers}
	case "smtp":
		op, payload = "security.smtp", map[string]any{"enable": body.Enable, "check": body.Check}
	case "process-killer":
		if s.ownValue(r) {
			writeError(w, 409, "all_servers", "The process killer has one list for every server: choose All servers above the page to change it")
			return
		}
		if len(body.Names) > 50 {
			writeError(w, 400, "invalid_names", "At most 50 process names")
			return
		}
		seen := map[string]bool{}
		names := []string{}
		for _, name := range body.Names {
			if !procNameRE.MatchString(name) {
				writeError(w, 400, "invalid_names", "Invalid process name: "+name)
				return
			}
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
		sort.Strings(names)
		if err := s.Store.SetSetting(settingProcKillEnabled, body.Enable); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		if err := s.Store.SetSetting(settingProcKillNames, names); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "security.prockill", "server", "", map[string]any{"enabled": body.Enable, "names": names})
		writeJSON(w, 200, map[string]any{"enabled": body.Enable, "names": names})
		return
	case "process-killer-run":
		_, names := s.procKillSettings()
		op, payload = "security.prockill", map[string]any{"names": names}
	default:
		writeError(w, 404, "not_found", "Unknown security setting")
		return
	}
	if area == "process-killer-run" {
		s.killProcessesNow(w, r, payload)
		return
	}
	result, ok := s.setting(w, r, op, op, payload, !body.Check)
	if !ok {
		return
	}
	if !body.Check {
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, op, "server", "", onNode(r, payload))
	}
	writeJSON(w, 200, result)
}

// killProcessesNow runs the process killer once, on every server for accounts or on the one of
// ?node=.
func (s *Server) killProcessesNow(w http.ResponseWriter, r *http.Request, payload map[string]any) {
	servers, ok := s.accountServers(w, r)
	if !ok {
		return
	}
	killed, problems := []any{}, []string{}
	for _, server := range servers {
		result, err := s.Agent.Call(server.endpoint, "security.prockill", payload)
		if err != nil {
			problems = append(problems, server.Name+": "+err.Error())
			continue
		}
		list, _ := result["killed"].([]any)
		killed = append(killed, list...)
	}
	if len(problems) == len(servers) {
		writeError(w, 502, "agent_error", strings.Join(problems, "; "))
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "security.prockill", "server", "", onNode(r, map[string]any{"names": payload["names"], "killed": len(killed)}))
	writeJSON(w, 200, map[string]any{"killed": killed, "otherServers": problems})
}

// Usage samples cost the agent a /proc scan and a 1-second wait, so results are reused
// for a few seconds: a page refreshing in a loop does not keep the agent busy.
const usageCacheTTL = 4 * time.Second // the Isolation page refreshes every 5 s

type usageEntry struct {
	at   time.Time
	item map[string]any
}

var (
	usageMu    sync.Mutex
	usageCache = map[int64]usageEntry{}
)

type usageAccount struct {
	id                 int64
	username, endpoint string
}

// usageFor samples live CPU, memory and process use of accounts on their own servers. A server
// that does not answer is in the error; the others' accounts are returned all the same.
func (s *Server) usageFor(accounts []usageAccount) (map[int64]map[string]any, error) {
	out := map[int64]map[string]any{}
	var problems error
	byNode := map[string][]usageAccount{}
	usageMu.Lock()
	for _, account := range accounts {
		if entry, ok := usageCache[account.id]; ok && time.Since(entry.at) < usageCacheTTL {
			out[account.id] = entry.item
			continue
		}
		byNode[account.endpoint] = append(byNode[account.endpoint], account)
	}
	usageMu.Unlock()
	for endpoint, list := range byNode {
		names := []string{}
		ids := map[string]int64{}
		for _, account := range list {
			names = append(names, account.username)
			ids[account.username] = account.id
		}
		result, err := s.Agent.Call(endpoint, "account.usage", map[string]any{"usernames": names})
		if err != nil {
			problems = errors.Join(problems, err)
			continue
		}
		items, _ := result["items"].([]any)
		usageMu.Lock()
		for _, raw := range items {
			item, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			name, _ := item["username"].(string)
			id, ok := ids[name]
			if !ok {
				continue
			}
			item["accountId"] = id
			out[id] = item
			usageCache[id] = usageEntry{at: time.Now(), item: item}
		}
		usageMu.Unlock()
	}
	return out, problems
}

// usageAccounts loads accounts for a usage query. where is SQL text: pass constants
// only, and values through args.
func (s *Server) usageAccounts(where string, args ...any) ([]usageAccount, error) {
	rows, err := s.Store.DB.Query(`SELECT a.id,a.username,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []usageAccount{}
	for rows.Next() {
		var account usageAccount
		if rows.Scan(&account.id, &account.username, &account.endpoint) == nil {
			list = append(list, account)
		}
	}
	return list, rows.Err()
}

// packageLimitsFor returns the resource limits that hold for the account.
func (s *Server) packageLimitsFor(accountID int64) map[string]any {
	// The account's own limits (Isolation page) win over the default, that over its package's.
	var cpu, memory, tasks, entry, ioMB, iops int
	if err := s.Store.DB.QueryRow(`SELECT COALESCE(a.lim_cpu_pct,d.lim_cpu_pct,p.lve_cpu_pct),COALESCE(a.lim_memory_mb,d.lim_memory_mb,p.lve_memory_mb),COALESCE(a.lim_max_processes,d.lim_max_processes,p.max_processes),
		COALESCE(a.lim_entry_processes,d.lim_entry_processes,p.entry_processes),COALESCE(a.lim_io_mbps,d.lim_io_mbps,p.lve_io_mbps),COALESCE(a.lim_iops,d.lim_iops,p.lve_iops)
		FROM accounts a JOIN packages p ON p.id=a.package_id LEFT JOIN account_limit_defaults d ON d.id=1 WHERE a.id=?`, accountID).Scan(&cpu, &memory, &tasks, &entry, &ioMB, &iops); err != nil {
		return map[string]any{}
	}
	return map[string]any{"cpuPct": cpu, "memoryMb": memory, "maxProcesses": tasks, "entryProcesses": entry, "ioMbps": ioMB, "iops": iops}
}

// writeAccountUsage answers with the live use and the limits of one account.
func (s *Server) writeAccountUsage(w http.ResponseWriter, id int64) {
	accounts, err := s.usageAccounts("a.id=? AND a.status<>'terminated'", id)
	if err != nil || len(accounts) == 0 {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	usage, err := s.usageFor(accounts)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	item := usage[id]
	if item == nil {
		item = map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"usage": item, "limits": s.packageLimitsFor(id)})
}

// accountResourceUsage is the admin view of one account's live use and package limits.
func (s *Server) accountResourceUsage(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid account")
		return
	}
	s.writeAccountUsage(w, id)
}

// myResourceUsage is the same view for the signed-in account owner.
func (s *Server) myResourceUsage(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	if u == nil || u.Role != "account" {
		writeError(w, 403, "forbidden", "Account login required")
		return
	}
	id, _, _, err := s.currentAccount(r)
	if err != nil {
		writeError(w, 404, "no_account", "No account")
		return
	}
	s.writeAccountUsage(w, id)
}

// serverResourceUsage lists every account that is not terminated, busiest CPU first.
func (s *Server) serverResourceUsage(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	accounts, err := s.usageAccounts("a.status<>'terminated' ORDER BY a.id LIMIT 2000")
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	usage, err := s.usageFor(accounts)
	if err != nil && len(usage) == 0 {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	problem := ""
	if err != nil {
		problem = err.Error()
	}
	items := []map[string]any{}
	for _, item := range usage {
		items = append(items, item)
	}
	sort.SliceStable(items, func(i, j int) bool {
		x, _ := items[i]["cpuPct"].(float64)
		y, _ := items[j]["cpuPct"].(float64)
		return x > y
	})
	writeJSON(w, 200, map[string]any{"items": items, "problem": problem})
}

// securityIsolation reports and changes server-wide account isolation: homes true closes
// every active home still open to other accounts; hidepid and tmp turn /proc hiding and a
// private /tmp per account login on or off (omitted: unchanged).
func (s *Server) securityIsolation(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	payload := map[string]any{}
	if r.Method == http.MethodPost {
		var body struct {
			Homes   bool  `json:"homes"`
			Hidepid *bool `json:"hidepid"`
			Tmp     *bool `json:"tmp"`
		}
		if !decode(w, r, &body) {
			return
		}
		payload["homes"] = body.Homes
		if body.Hidepid != nil {
			payload["hidepid"] = *body.Hidepid
		}
		if body.Tmp != nil {
			payload["tmp"] = *body.Tmp
		}
	}
	result, ok := s.setting(w, r, "security.isolation", "security.isolation", payload, r.Method == http.MethodPost)
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "security.isolation", "server", "", onNode(r, payload))
	}
	writeJSON(w, 200, result)
}

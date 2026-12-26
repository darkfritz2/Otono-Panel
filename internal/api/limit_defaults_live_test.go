package api

import "testing"

// TestLiveLimitDefaults: the Default row reaches the accounts without their own value, and only those.
func TestLiveLimitDefaults(t *testing.T) {
	l := newLive(t)
	inherits, _ := l.account("zzinherits")
	own, _ := l.account("zzown")
	gone, _ := l.account("zzgone")
	l.exec("UPDATE accounts SET lim_cpu_pct=150 WHERE id=?", own)
	l.exec("UPDATE accounts SET status='terminated' WHERE id=?", gone)
	admin := l.browser()
	admin.userPort = false
	if status := admin.login("admin", testPassword); status != 200 {
		t.Fatalf("admin sign-in: %d", status)
	}
	save := func(limits map[string]any) {
		t.Helper()
		l.exec("DELETE FROM jobs")
		admin.want(200, "PUT", "/api/isolation/defaults", map[string]any{"limits": limits})
	}
	jobs := func(account int64, sites string) int {
		return l.count(`SELECT COUNT(*) FROM jobs WHERE type='account.resources' AND JSON_VALUE(payload,'$.accountId')=? AND JSON_EXTRACT(payload,'$.sites')=`+sites, account)
	}
	cpu := func(account int64) any { return l.s.packageLimitsFor(account)["cpuPct"] }
	before := cpu(inherits)

	save(map[string]any{"cpuPct": 400})
	if cpu(inherits) != 400 || cpu(own) != 150 {
		t.Errorf("CPU %v and %v, want 400 from the default and the account's own 150", cpu(inherits), cpu(own))
	}
	if jobs(inherits, "false") != 1 || l.count("SELECT COUNT(*) FROM jobs") != 1 {
		t.Error("a new CPU default must queue one job, for the account without its own CPU")
	}
	save(map[string]any{"cpuPct": 400})
	if l.count("SELECT COUNT(*) FROM jobs") != 0 {
		t.Error("an unchanged default queued jobs")
	}
	save(map[string]any{"cpuPct": 400, "entryProcesses": 20})
	if jobs(inherits, "true") != 1 || jobs(own, "true") != 1 || l.count("SELECT COUNT(*) FROM jobs") != 2 {
		t.Error("new entry processes must re-apply the sites of both live accounts")
	}
	admin.want(400, "PUT", "/api/isolation/defaults", map[string]any{"limits": map[string]any{"entryProcesses": 0}})
	if cpu(inherits) != 400 {
		t.Error("a refused save changed the defaults")
	}
	save(map[string]any{})
	if cpu(inherits) != before {
		t.Errorf("CPU %v without a default, want the package's %v", cpu(inherits), before)
	}
	l.signedIn("zzinherits", testPassword).want(403, "PUT", "/api/isolation/defaults", map[string]any{"limits": map[string]any{"cpuPct": 0}})
}

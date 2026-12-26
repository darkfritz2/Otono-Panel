package api

import "testing"

// TestLiveWordPressPush runs the checks of a push against a scratch database; the job stays queued.
func TestLiveWordPressPush(t *testing.T) {
	l := newLive(t)
	account, _ := l.account("zzpush")
	other, _ := l.account("zzother")
	add := func(account int64, name, status, database string, of any) int64 {
		return l.exec("INSERT INTO app_services(account_id,name,runtime,app_root,status,domain,db_name,staging_of) VALUES (?,?,'wordpress',?,?,'zzpush.test',?,?)", account, name, "public_html/"+name, status, database, of)
	}
	live := add(account, "live", "active", "", nil)
	second := add(account, "second", "active", "", nil)
	failed := add(account, "failed", "failed", "", nil)
	foreign := add(other, "foreign", "active", "", nil)
	copied := add(account, "copied", "active", "wpstg_a", live)
	old := add(account, "old", "active", "wpstg_b", nil)
	owner := l.signedIn("zzpush", testPassword)
	path := func(id int64) string { return "/api/account/wordpress/sites/" + toText(id) + "/push" }
	body := func(liveID int64, what string) map[string]any {
		return map[string]any{"liveId": liveID, "what": what}
	}

	for _, what := range []string{"", "all", "Files"} {
		owner.want(400, "POST", path(copied), body(live, what))
	}
	owner.want(400, "POST", path(copied), body(second, "both")) // made from another site
	for _, id := range []int64{0, old, failed, foreign} {
		owner.want(400, "POST", path(old), body(id, "both"))
	}
	owner.want(409, "POST", path(second), body(live, "both")) // not a copy
	owner.want(404, "POST", path(foreign), body(live, "both"))
	if n := l.count("SELECT COUNT(*) FROM jobs"); n != 0 {
		t.Fatalf("%d jobs after refusals", n)
	}
	owner.want(202, "POST", path(copied), body(live, "both"))
	if n := l.count("SELECT COUNT(*) FROM jobs WHERE type='wordpress.push' AND JSON_VALUE(payload,'$.appId')=? AND JSON_VALUE(payload,'$.sourceAppId')=? AND JSON_VALUE(payload,'$.mode')='both'", live, copied); n != 1 {
		t.Errorf("%d push jobs from the copy to the live site, want 1", n)
	}
	if n := l.count("SELECT COUNT(*) FROM audit_logs WHERE action='wordpress.push'"); n != 1 {
		t.Errorf("%d audit entries, want 1", n)
	}
	owner.want(409, "POST", path(old), body(second, "files")) // one task at a time
	l.exec("DELETE FROM jobs")
	owner.want(202, "POST", path(old), body(second, "files"))
	l.exec("DELETE FROM jobs")
	owner.want(202, "POST", path(live), map[string]any{"what": "undo"})
}

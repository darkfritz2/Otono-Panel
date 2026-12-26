package api

import (
	"testing"

	"otonopanel/v3/internal/security"
)

// TestLiveMailLimit: the package's mail limit is stored, checked, and sent to its accounts only when it changed.
func TestLiveMailLimit(t *testing.T) {
	l := newLive(t)
	account, _ := l.account("zzmaillimit")
	pkg := l.count("SELECT package_id FROM accounts WHERE id=?", account)
	admin := l.browser()
	admin.userPort = false
	if status := admin.login("admin", testPassword); status != 200 {
		t.Fatalf("admin sign-in: %d", status)
	}
	path := "/api/packages/" + security.Itoa(int64(pkg))
	stored := func() int {
		return l.count("SELECT COALESCE(mail_per_hour,-1) FROM packages WHERE id=?", pkg)
	}
	set := func(body map[string]any, want, jobs int) {
		t.Helper()
		l.exec("DELETE FROM jobs")
		body["name"] = "zz mail limit"
		admin.want(200, "PATCH", path, body)
		if got := stored(); got != want {
			t.Errorf("%v: stored %d, want %d", body, got, want)
		}
		if got := l.count("SELECT COUNT(*) FROM jobs WHERE type='account.resources' AND JSON_VALUE(payload,'$.accountId')=?", account); got != jobs {
			t.Errorf("%v: %d jobs, want %d", body, got, jobs)
		}
	}
	set(map[string]any{}, -1, 1) // the other limits change with this first save
	set(map[string]any{"mailPerHour": 50}, 50, 1)
	set(map[string]any{"mailPerHour": 50}, 50, 0)
	set(map[string]any{}, 50, 0) // a client that does not know the field
	set(map[string]any{"mailPerHour": nil}, 50, 0)
	set(map[string]any{"mailPerHour": 0}, 0, 1)
	for _, wrong := range []any{-2, 1000001, "5"} {
		admin.want(400, "PATCH", path, map[string]any{"name": "zz mail limit", "mailPerHour": wrong})
	}
	if stored() != 0 {
		t.Error("a refused save changed the limit")
	}
	set(map[string]any{"mailPerHour": -1}, -1, 1)
	if l.count("SELECT COUNT(*) FROM audit_logs WHERE action='package.update' AND JSON_VALUE(metadata,'$.mailPerHour')='50'") == 0 {
		t.Error("the limit is not in the audit log")
	}
	// The lists still show the package and the account while nothing is set.
	for _, list := range []string{"/api/packages", "/api/isolation/accounts"} {
		if items, _ := admin.want(200, "GET", list, nil)["items"].([]any); len(items) == 0 {
			t.Errorf("%s is empty", list)
		}
	}
	admin.want(200, "PUT", "/api/accounts/"+security.Itoa(account)+"/limits", map[string]any{"limits": map[string]any{"mailPerHour": 20}})
	if l.count("SELECT lim_mail_per_hour FROM accounts WHERE id=?", account) != 20 {
		t.Error("the account's own limit was not stored")
	}
	admin.want(400, "PUT", "/api/accounts/"+security.Itoa(account)+"/limits", map[string]any{"limits": map[string]any{"mailPerHour": -1}})
	l.signedIn("zzmaillimit", testPassword).want(403, "PATCH", path, map[string]any{"mailPerHour": 0})
}

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

func TestBulkRequestInvalid(t *testing.T) {
	ids := func(n int) []int64 {
		out := make([]int64, n)
		for i := range out {
			out[i] = int64(i + 1)
		}
		return out
	}
	admin := int64(0)
	for name, c := range map[string]struct {
		body bulkRequest
		want string // part of the message; "" when accepted
	}{
		"most allowed":   {bulkRequest{Action: "unsuspend", IDs: ids(bulkAccountsMax)}, ""},
		"one too many":   {bulkRequest{Action: "unsuspend", IDs: ids(bulkAccountsMax + 1)}, "Up to 100 accounts"},
		"none":           {bulkRequest{Action: "unsuspend"}, "at least one"},
		"bad id":         {bulkRequest{Action: "unsuspend", IDs: []int64{1, 0}}, "Invalid account"},
		"terminate":      {bulkRequest{Action: "terminate", IDs: ids(1)}, "not available"},
		"quota":          {bulkRequest{Action: "change_quota", IDs: ids(1)}, "not available"},
		"long reason":    {bulkRequest{Action: "suspend", IDs: ids(1), Reason: strings.Repeat("ă", 501)}, "500"},
		"reason fits":    {bulkRequest{Action: "suspend", IDs: ids(1), Reason: strings.Repeat("ă", 500)}, ""},
		"no owner":       {bulkRequest{Action: "change_owner", IDs: ids(1)}, "owner"},
		"administrator":  {bulkRequest{Action: "change_owner", IDs: ids(1), ResellerID: &admin}, ""},
		"not an address": {bulkRequest{Action: "change_ip", IDs: ids(1), IPAddress: "10.0.0.1;x"}, "Invalid IP"},
		"IPv6":           {bulkRequest{Action: "change_ip", IDs: ids(1), IPAddress: "2001:db8::1"}, "IPv4"},
	} {
		denied := c.body.invalid()
		if (c.want == "") != (denied == nil) || denied != nil && !strings.Contains(denied.Message, c.want) {
			t.Errorf("%s: %+v, want %q", name, denied, c.want)
		}
	}
	twice := bulkRequest{Action: "unsuspend", IDs: []int64{3, 1, 3}}
	if denied := twice.invalid(); denied != nil || !reflect.DeepEqual(twice.IDs, []int64{3, 1}) {
		t.Errorf("duplicates: %v %v", denied, twice.IDs)
	}
}

// bulkRun runs the plan over accounts held in memory and returns "result message" per id, and
// the ids that were written.
func bulkRun(p *bulkPlan, accounts map[int64]accountRow, broken int64) (map[int64]string, []int64, []bulkResult) {
	var applied []int64
	results := p.run(func(id int64) (*accountRow, *actionError) {
		a, ok := accounts[id]
		if !ok {
			return nil, errAccountNotFound
		}
		a.ID = id
		return &a, nil
	}, func(a *accountRow) *actionError {
		if a.ID == broken {
			return internalError(errors.New("secret detail of the database"))
		}
		applied = append(applied, a.ID)
		return nil
	})
	out := map[int64]string{}
	for _, r := range results {
		out[r.ID] = strings.TrimSpace(r.Result + " " + r.Message)
	}
	return out, applied, results
}

func TestActionErrorHidesServerErrors(t *testing.T) {
	w := httptest.NewRecorder()
	internalError(errors.New("secret detail of the database")).write(w)
	if w.Code != 500 || strings.Contains(w.Body.String(), "secret") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	errPackageNotFound.write(w)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "Package not found") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

func TestBulkMixedResults(t *testing.T) {
	accounts := map[int64]accountRow{
		1: {Domain: "a.test", Status: "active"},
		2: {Domain: "b.test", Status: "suspended"},
		3: {Domain: "c.test", Status: "active"},
		4: {Domain: "d.test", Status: "terminating"},
		5: {Domain: "e.test", Status: "active"},
	}
	body := bulkRequest{Action: "suspend", IDs: []int64{1, 2, 3, 4, 99, 5}}
	got, applied, results := bulkRun(&bulkPlan{bulkRequest: body}, accounts, 3)
	want := map[int64]string{
		1: "queued", 2: "skipped Account is already suspended",
		3:  "skipped Something went wrong on the server; try this account again",
		4:  "skipped Account operation is already in progress or terminated",
		99: "skipped Account not found", 5: "queued",
	}
	if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(applied, []int64{1, 5}) || len(results) != 6 {
		t.Fatalf("got %v, applied %v", got, applied)
	}
	body.DryRun = true
	got, applied, _ = bulkRun(&bulkPlan{bulkRequest: body}, accounts, 3)
	if got[1] != "ready" || got[3] != "ready" || got[2] != want[2] || len(applied) != 0 {
		t.Fatalf("dry run: %v, applied %v", got, applied)
	}
	if got, _, _ := bulkRun(&bulkPlan{bulkRequest: bulkRequest{Action: "unsuspend", IDs: []int64{1, 2}}}, map[int64]accountRow{
		1: {Status: "active"}, 2: {Status: "suspended", PreventUnsuspend: true}}, 0); got[1] != "skipped Account is not suspended" || got[2] != "skipped Unsuspend protection is enabled" {
		t.Fatalf("unsuspend: %v", got)
	}
}

func TestBulkResellerOwnAccountsOnly(t *testing.T) {
	accounts := map[int64]accountRow{
		1: {Domain: "mine.test", Status: "active", ResellerID: 7, IP: "10.0.0.1"},
		2: {Domain: "theirs.test", Status: "active", ResellerID: 8, IP: "10.0.0.1"},
		3: {Domain: "admins.test", Status: "active", IP: "10.0.0.1"},
	}
	all := []string{"create_accounts", "suspend_accounts"}
	for _, body := range []bulkRequest{{Action: "suspend"}, {Action: "change_package"}, {Action: "change_ip", IPAddress: "10.0.0.2"}} {
		for _, dry := range []bool{false, true} {
			body.IDs, body.DryRun = []int64{1, 2, 3, 99}, dry
			p := &bulkPlan{bulkRequest: body, reseller: &store.Reseller{ID: 7, Privileges: all, IPs: []string{"10.0.0.2"}}, pkg: store.Package{ID: 5, Name: "Gold"}}
			got, applied, results := bulkRun(p, accounts, 0)
			if strings.HasPrefix(got[1], "skipped") || !dry && !reflect.DeepEqual(applied, []int64{1}) {
				t.Errorf("%s: own account %v, applied %v", body.Action, got, applied)
			}
			// A foreign account looks exactly like one that does not exist.
			for _, r := range results[1:] {
				if (r != bulkResult{ID: r.ID, Result: "skipped", Message: "Account not found"}) {
					t.Errorf("%s: leaks %+v", body.Action, r)
				}
			}
		}
	}
	p := &bulkPlan{bulkRequest: bulkRequest{Action: "suspend", IDs: []int64{1}}, reseller: &store.Reseller{ID: 7, Privileges: []string{"create_accounts"}}}
	if got, applied, _ := bulkRun(p, accounts, 0); !strings.Contains(got[1], "suspend_accounts privilege") || applied != nil {
		t.Errorf("privilege: %v", got)
	}
	p = &bulkPlan{bulkRequest: bulkRequest{Action: "change_ip", IDs: []int64{1}, IPAddress: "10.0.0.9"}, reseller: &store.Reseller{ID: 7, Privileges: all, IPs: []string{"10.0.0.2"}}}
	if got, applied, _ := bulkRun(p, accounts, 0); !strings.Contains(got[1], "delegated") || applied != nil {
		t.Errorf("IP: %v", got)
	}
}

// Each account alone would fit; the batch must stop at the limit.
func TestBulkLimitsHoldForTheBatch(t *testing.T) {
	small := accountRow{Status: "active", ResellerID: 7, PackageID: 1, DiskMB: 10, BandwidthMB: 10}
	accounts := map[int64]accountRow{1: small, 2: small, 3: small}
	ids := []int64{1, 2, 3}
	for name, limits := range map[string]store.Reseller{
		"disk":      {MaxDiskMB: 110, DiskUsedMB: 30},
		"bandwidth": {MaxBandwidthMB: 110, BandwidthUsedMB: 30},
	} {
		limits.ID, limits.Privileges = 7, []string{"create_accounts"}
		p := &bulkPlan{bulkRequest: bulkRequest{Action: "change_package", IDs: ids}, reseller: &limits, pkg: store.Package{ID: 2, DiskMB: 50, BandwidthMB: 50}}
		got, applied, _ := bulkRun(p, accounts, 0)
		if !reflect.DeepEqual(applied, []int64{1, 2}) || !strings.Contains(got[3], name+" limit would be exceeded") {
			t.Errorf("package, %s: %v, applied %v", name, got, applied)
		}
	}
	// A smaller package frees nothing until its job is done.
	p := &bulkPlan{bulkRequest: bulkRequest{Action: "change_package", IDs: []int64{1, 2}}, pkg: store.Package{ID: 2, DiskMB: 40},
		reseller: &store.Reseller{ID: 7, Privileges: []string{"create_accounts"}, MaxDiskMB: 100, DiskUsedMB: 90}}
	big := small
	big.DiskMB = 80
	if got, applied, _ := bulkRun(p, map[int64]accountRow{1: big, 2: small}, 0); !reflect.DeepEqual(applied, []int64{1}) {
		t.Errorf("shrink then grow: %v", got)
	}

	// Nothing stops an administrator, who is told; an account of the administrator's own has no limits.
	small.IP = "10.0.0.1"
	own := small
	own.ResellerID = 0
	for _, c := range []struct {
		body bulkRequest
		pkg  store.Package
		want map[int64]string
	}{
		{bulkRequest{Action: "change_package"}, store.Package{ID: 2, DiskMB: 50}, map[int64]string{1: "", 2: "", 3: "Reseller disk limit would be exceeded", 4: ""}},
		{bulkRequest{Action: "change_package"}, store.Package{ID: 2, DiskMB: 50, ResellerID: 8}, map[int64]string{1: "This package belongs to another reseller", 4: ""}},
		{bulkRequest{Action: "change_ip", IPAddress: "10.0.0.2"}, store.Package{}, map[int64]string{1: "", 4: ""}},
		{bulkRequest{Action: "change_ip", IPAddress: "10.0.0.3"}, store.Package{}, map[int64]string{1: "This IP address is not delegated to the account's reseller", 4: ""}},
	} {
		c.body.IDs = []int64{1, 2, 3, 4}
		p := &bulkPlan{bulkRequest: c.body, pkg: c.pkg, limitsOf: func(id int64) (store.Reseller, *actionError) {
			return store.Reseller{ID: id, MaxDiskMB: 110, DiskUsedMB: 30, IPs: []string{"10.0.0.2"}}, nil
		}}
		_, applied, results := bulkRun(p, map[int64]accountRow{1: small, 2: small, 3: small, 4: own}, 0)
		if len(applied) != 4 {
			t.Errorf("%s: a warning stopped an administrator: %v", c.body.Action, applied)
		}
		for _, result := range results {
			if want, ok := c.want[result.ID]; ok && result.Message != want {
				t.Errorf("%s, account %d: %q, want %q", c.body.Action, result.ID, result.Message, want)
			}
		}
	}

	seven := int64(7)
	free := accountRow{Status: "active", DiskMB: 10, BandwidthMB: 10, IP: "10.0.0.1"}
	accounts = map[int64]accountRow{1: free, 2: free, 3: free}
	for name, limits := range map[string]store.Reseller{
		"account limit": {MaxAccounts: 5, AccountCount: 3},
		"disk limit":    {MaxDiskMB: 100, DiskUsedMB: 80},
		"bandwidth":     {MaxBandwidthMB: 100, BandwidthUsedMB: 80},
	} {
		limits.ID, limits.IPs = 7, []string{"10.0.0.1"}
		p := &bulkPlan{bulkRequest: bulkRequest{Action: "change_owner", IDs: ids, ResellerID: &seven}, owner: &limits}
		got, applied, _ := bulkRun(p, accounts, 0)
		if !reflect.DeepEqual(applied, []int64{1, 2}) || got[1] != "done" || !strings.Contains(got[3], name) {
			t.Errorf("owner, %s: %v, applied %v", name, got, applied)
		}
	}
}

func TestOwnerChangeDenied(t *testing.T) {
	to := &store.Reseller{ID: 7, IPs: []string{"10.0.0.1"}}
	ok := accountRow{IP: "10.0.0.1", DiskMB: 10, BandwidthMB: 10}
	with := func(change func(*accountRow)) accountRow { a := ok; change(&a); return a }
	for name, c := range map[string]struct {
		a    accountRow
		to   *store.Reseller
		want string
	}{
		"fits":                  {ok, to, ""},
		"to administrator":      {ok, nil, ""},
		"reseller's package":    {with(func(a *accountRow) { a.PackageOwner = 8 }), nil, "belongs to a reseller"},
		"other's package":       {with(func(a *accountRow) { a.PackageOwner = 8 }), to, "another reseller"},
		"own package":           {with(func(a *accountRow) { a.PackageOwner = 7 }), to, ""},
		"address not delegated": {with(func(a *accountRow) { a.IP = "10.0.0.2" }), to, "not delegated"},
		"unlimited":             {with(func(a *accountRow) { a.DiskMB = 0 }), &store.Reseller{ID: 7, MaxDiskMB: 5}, "Unlimited"},
		"package job waiting":   {with(func(a *accountRow) { a.PendingPackages = 1 }), to, "still running"},
	} {
		denied := ownerChangeDenied(&c.a, c.to)
		if (c.want == "") != (denied == nil) || denied != nil && !strings.Contains(denied.Message, c.want) {
			t.Errorf("%s: %+v, want %q", name, denied, c.want)
		}
	}
}

// TestBulkAccountsLive runs the handlers on MariaDB. It needs an empty scratch database
// (store.Open migrates it), never the panel's own:
// OTONO_TEST_DSN=user:pass@unix(/var/lib/mysql/mysql.sock)/otono_zztest
func TestBulkAccountsLive(t *testing.T) {
	dsn := os.Getenv("OTONO_TEST_DSN")
	if dsn == "" {
		t.Skip("OTONO_TEST_DSN not set")
	}
	st, err := store.Open(config.Config{DSN: dsn, AdminPassword: os.Getenv("OTONO_ADMIN_PASSWORD")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() }) // runs last: cleanups run in reverse order
	s := &Server{Store: st}
	insert := func(q string, args ...any) int64 {
		t.Helper()
		res, err := st.DB.Exec(q, args...)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	number := func(q string, args ...any) (n int) {
		t.Helper()
		if err := st.DB.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}
	if number("SELECT COUNT(*) FROM accounts") != 0 {
		t.Fatal("not an empty scratch database")
	}
	t.Cleanup(func() { // a second run needs the database without accounts again
		for _, q := range []string{"DELETE FROM jobs", "DELETE FROM accounts", "DELETE FROM resellers", "DELETE FROM packages WHERE name LIKE 'zz%'", "DELETE FROM users WHERE username LIKE 'zz%'"} {
			if _, err := st.DB.Exec(q); err != nil {
				t.Errorf("%s: %v", q, err)
			}
		}
	})
	user := func(name, role string) int64 {
		return insert("INSERT INTO users(username,email,password_hash,role,status) VALUES (?,?,'x',?,'active')", name, name+"@example.invalid", role)
	}
	reseller := func(name string, maxAccounts, maxDisk int) (store.User, int64) {
		uid := user(name, "reseller")
		rid := insert(`INSERT INTO resellers(user_id,company,status,max_accounts,max_disk_mb,max_bandwidth_mb,nameserver1,nameserver2,privileges) VALUES (?,?,'active',?,?,0,'','','["create_accounts","suspend_accounts"]')`, uid, name, maxAccounts, maxDisk)
		insert("INSERT INTO reseller_ips(reseller_id,ip_address) VALUES (?,'10.0.0.1')", rid)
		return store.User{ID: uid, Username: name, Role: "reseller"}, rid
	}
	nodeID := number("SELECT MIN(id) FROM nodes")
	pkg := func(name string, disk int, owner any) int64 {
		return insert("INSERT INTO packages(name,disk_mb,bandwidth_mb,reseller_id) VALUES (?,?,1000,?)", name, disk, owner)
	}
	account := func(name string, packageID int64, owner any) int64 {
		return insert(`INSERT INTO accounts(user_id,package_id,node_id,reseller_id,domain,username,home_dir,status,ip_address) VALUES (?,?,?,?,?,?,?,'active','10.0.0.1')`,
			user(name, "account"), packageID, nodeID, owner, name+".test", name, "/home/"+name)
	}
	admin := store.User{ID: int64(number("SELECT MIN(id) FROM users")), Username: "admin", Role: "admin"}
	anna, annaID := reseller("zzanna", 5, 250)
	_, bobID := reseller("zzbob", 2, 0)
	small, gold, bobs := pkg("zz_small", 50, nil), pkg("zz_gold", 100, nil), pkg("zzbob_own", 60, bobID)
	a1, a2, a3 := account("zza1", small, annaID), account("zza2", small, annaID), account("zza3", small, annaID)
	b1, free := account("zzb1", small, bobID), account("zzfree", small, nil)

	post := func(u store.User, handler http.HandlerFunc, id int64, body map[string]any) (int, string, map[int64]string) {
		t.Helper()
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", "/api/accounts/bulk", strings.NewReader(string(raw)))
		r.SetPathValue("id", jsonNumber(id))
		w := httptest.NewRecorder()
		handler(w, r.WithContext(context.WithValue(r.Context(), userKey, u)))
		var answer struct{ Items []bulkResult }
		_ = json.Unmarshal(w.Body.Bytes(), &answer)
		out := map[int64]string{}
		for _, i := range answer.Items {
			out[i.ID] = strings.TrimSpace(i.Result + " " + i.Message)
		}
		return w.Code, w.Body.String(), out
	}
	expect := func(name string, got, want map[int64]string) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: got %v, want %v", name, got, want)
		}
	}
	jobs := func(kind string) int {
		return number("SELECT COUNT(*) FROM jobs WHERE type=? AND status='queued'", kind)
	}

	// 150 of 250 MB are used; each change adds 50: two fit.
	change := map[string]any{"action": "change_package", "packageId": gold, "ids": []int64{a1, b1, a2, free, a3}, "dryRun": true}
	want := map[int64]string{a1: "ready", a2: "ready", a3: "skipped Reseller disk limit would be exceeded", b1: "skipped Account not found", free: "skipped Account not found"}
	_, body, got := post(anna, s.bulkAccounts, 0, change)
	expect("dry run", got, want)
	if strings.Contains(body, "zzb1") || strings.Contains(body, "zzfree") || jobs("account.package") != 0 {
		t.Fatalf("dry run leaks or writes: %s", body)
	}
	change["dryRun"] = false
	want[a1], want[a2] = "queued", "queued"
	_, _, got = post(anna, s.bulkAccounts, 0, change)
	expect("package", got, want)
	if jobs("account.package") != 2 || number("SELECT COUNT(*) FROM audit_logs WHERE action='account.package.change' AND JSON_VALUE(metadata,'$.bulk') AND target_id IN (?,?)", a1, a2) != 2 {
		t.Fatal("one job and one audit entry per changed account")
	}
	// The queued changes count already, for one account and for many.
	if r, err := s.resellerByUser(anna.ID); err != nil || r.DiskUsedMB != 250 || r.AccountCount != 3 {
		t.Fatalf("usage with queued changes: %+v %v", r, err)
	}
	for name, h := range map[string]http.HandlerFunc{"bulk": s.bulkAccounts, "single": s.accountAction} {
		if code, body, _ := post(anna, h, a3, map[string]any{"action": "change_package", "packageId": small, "ids": []int64{a3}}); code != 409 || !strings.Contains(body, "still running") {
			t.Fatalf("%s while one runs: %d %s", name, code, body)
		}
	}
	if code, body, _ := post(anna, s.bulkAccounts, 0, map[string]any{"action": "change_package", "packageId": bobs, "ids": []int64{a3}}); code != 400 || strings.Contains(body, "zzbob_own") {
		t.Fatalf("other reseller's package: %d %s", code, body)
	}

	// One batch at a time per user; a dry run is always possible.
	bulkRunning.Store(anna.ID, true)
	if code, body, _ := post(anna, s.bulkAccounts, 0, map[string]any{"action": "suspend", "ids": []int64{a3}}); code != 409 || jobs("account.suspend") != 0 {
		t.Fatalf("second batch at once: %d %s", code, body)
	}
	if code, _, _ := post(anna, s.bulkAccounts, 0, map[string]any{"action": "suspend", "ids": []int64{a3}, "dryRun": true}); code != 200 {
		t.Fatalf("dry run meanwhile: %d", code)
	}
	bulkRunning.Delete(anna.ID)

	// An account whose cleanup is not finished still counts.
	insert("UPDATE accounts SET status='terminated' WHERE id=?", a3)
	if r, err := s.resellerByUser(anna.ID); err != nil || r.DiskUsedMB != 250 || r.AccountCount != 3 {
		t.Fatalf("usage with a terminated account: %+v %v", r, err)
	}
	insert("UPDATE accounts SET status='active' WHERE id=?", a3)

	// An administrator may go over the limit and is told so.
	if code, body, _ := post(admin, s.accountAction, a3, map[string]any{"action": "change_package", "packageId": gold}); code != 202 || !strings.Contains(body, `"warning":"Reseller disk limit would be exceeded"`) {
		t.Fatalf("administrator over the reseller's limit: %d %s", code, body)
	}
	insert("DELETE FROM jobs WHERE JSON_VALUE(payload,'$.accountId')=?", a3)

	// Retrying a failed package change checks the limits again; 250 of 250 MB are used.
	failed := insert(`INSERT INTO jobs(type,status,payload) VALUES ('account.package','failed',JSON_OBJECT('accountId',?,'packageId',?))`, a3, gold)
	if code, body, _ := post(admin, s.retryJob, failed, map[string]any{}); code != 409 || !strings.Contains(body, "disk limit") || jobs("account.package") != 2 {
		t.Fatalf("retry over the limit: %d %s", code, body)
	}
	insert("UPDATE resellers SET max_disk_mb=300 WHERE id=?", annaID)
	if code, body, _ := post(admin, s.retryJob, failed, map[string]any{}); code != 200 || jobs("account.package") != 3 {
		t.Fatalf("retry that fits: %d %s", code, body)
	}
	insert("UPDATE resellers SET max_disk_mb=250 WHERE id=?", annaID)
	insert("DELETE FROM jobs WHERE id=?", failed)
	failed = insert(`INSERT INTO jobs(type,status,payload) VALUES ('account.package','failed',JSON_OBJECT('accountId',?,'packageId',?))`, free, gold)
	if code, body, _ := post(admin, s.retryJob, failed, map[string]any{}); code != 200 {
		t.Fatalf("retry of the administrator's account: %d %s", code, body)
	}
	insert("DELETE FROM jobs WHERE id=?", failed)

	// Usage that cannot be read is an error, never "0 used".
	insert("RENAME TABLE jobs TO zz_jobs")
	listCode, listBody, _ := post(admin, s.listResellers, 0, map[string]any{})
	insert("RENAME TABLE zz_jobs TO jobs")
	if listCode != 500 || strings.Contains(listBody, "zzanna") {
		t.Fatalf("resellers without usage: %d %s", listCode, listBody)
	}
	if code, body, _ := post(admin, s.listResellers, 0, map[string]any{}); code != 200 || !strings.Contains(body, "zzanna") {
		t.Fatalf("resellers: %d %s", code, body)
	}

	// Only an administrator changes owners; bob has room for one more.
	owner := map[string]any{"action": "change_owner", "resellerId": bobID, "ids": []int64{free, a1, a3, b1}}
	if code, _, _ := post(anna, s.bulkAccounts, 0, owner); code != 403 {
		t.Fatalf("owner change by a reseller: %d", code)
	}
	_, _, got = post(admin, s.bulkAccounts, 0, owner)
	expect("owner", got, map[int64]string{free: "done", a1: "skipped A package or IP change of this account is still running; try again in a moment",
		a3: "skipped Reseller account limit reached", b1: "skipped The account already belongs to this owner"})
	if number("SELECT COUNT(*) FROM accounts WHERE reseller_id=?", bobID) != 2 {
		t.Fatal("owner not changed")
	}

	_, _, got = post(anna, s.bulkAccounts, 0, map[string]any{"action": "suspend", "reason": "unpaid", "preventUnsuspend": true, "ids": []int64{a1, b1}})
	expect("suspend", got, map[int64]string{a1: "queued", b1: "skipped Account not found"})
	if number("SELECT COUNT(*) FROM accounts WHERE id=? AND status='suspending' AND suspend_reason='unpaid' AND prevent_unsuspend=1", a1) != 1 || jobs("account.suspend") != 1 {
		t.Fatal("suspend not saved")
	}
	if code, _, _ := post(admin, s.accountAction, b1, map[string]any{"action": "suspend", "reason": "x"}); code != 202 || jobs("account.suspend") != 2 {
		t.Fatalf("single suspend: %d", code)
	}
	if code, _, _ := post(store.User{ID: 1, Role: "account"}, s.bulkAccounts, 0, owner); code != 403 {
		t.Fatalf("account user: %d", code)
	}

	// A server of the test's own, not the one this machine may run.
	if _, err := st.DB.Exec("UPDATE nodes SET endpoint=?", fakeAgent(t, func(string, map[string]any) (map[string]any, error) {
		return map[string]any{"cards": []any{map[string]any{"address": "198.51.100.1", "interface": "eth0"}}}, nil
	})); err != nil {
		t.Fatal(err)
	}
	_, _, got = post(admin, s.bulkAccounts, 0, map[string]any{"action": "change_ip", "ipAddress": " 10.0.0.2 ", "ids": []int64{a2, b1}})
	expect("IP", got, map[int64]string{a2: "queued This IP address is not delegated to the account's reseller. 10.0.0.2 is not on the server of this account, so its sites are not reached there until you add it on control-1 (Networking > IP addresses)", b1: "skipped Account operation is already in progress or terminated"})
	if number("SELECT COUNT(*) FROM jobs WHERE type='account.ip' AND JSON_VALUE(payload,'$.ipAddress')='10.0.0.2' AND JSON_VALUE(payload,'$.accountId')=?", a2) != 1 {
		t.Fatal("IP job")
	}
	if code, body, _ := post(admin, s.bulkAccounts, 0, map[string]any{"action": "terminate", "ids": []int64{a2}}); code != 400 {
		t.Fatalf("terminate: %d %s", code, body)
	}
	// The single terminate shares setAccountState: what is kept, and the backup first, must reach the jobs.
	if code, _, _ := post(admin, s.accountAction, free, map[string]any{"action": "terminate", "keepDns": true}); code != 202 ||
		number(`SELECT COUNT(*) FROM jobs WHERE type='account.terminate' AND JSON_VALUE(payload,'$.accountId')=? AND JSON_VALUE(payload,'$.keepDns') AND NOT JSON_VALUE(payload,'$.keepHome')
			AND JSON_VALUE(payload,'$.username')='zzfree' AND JSON_VALUE(payload,'$.homeDir')='/home/zzfree' AND JSON_VALUE(payload,'$.previousStatus')='active'`, free) != 1 {
		t.Fatalf("single terminate: %d", code)
	}
	if code, _, _ := post(admin, s.accountAction, a3, map[string]any{"action": "terminate", "keepHome": true, "backupFirst": true}); code != 202 || jobs("account.terminate") != 1 ||
		number(`SELECT COUNT(*) FROM jobs WHERE type='backup.create' AND JSON_VALUE(payload,'$.thenTerminate.accountId')=? AND JSON_VALUE(payload,'$.thenTerminate.keepHome') AND NOT JSON_VALUE(payload,'$.thenTerminate.keepDns')`, a3) != 1 {
		t.Fatalf("terminate after a backup: %d", code)
	}
}

func jsonNumber(id int64) string { raw, _ := json.Marshal(id); return string(raw) }

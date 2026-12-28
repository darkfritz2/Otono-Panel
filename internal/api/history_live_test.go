package api

import (
	"sync/atomic"
	"testing"
	"time"

	"otonopanel/v3/internal/metricssched"
)

// TestAuditPruneLive: old audit entries can be deleted without the check of the chain reading the
// cut as tampering, also when every entry went. Database as in access_live_test.go.
func TestAuditPruneLive(t *testing.T) {
	l := newLive(t)
	admin := l.browser()
	admin.userPort = false
	if admin.login("admin", testPassword) != 200 {
		t.Fatal("the administrator could not sign in")
	}
	verified := func(step string, want int) {
		t.Helper()
		status, out := admin.call("GET", "/api/audit/verify", nil)
		if status != 200 || out["ok"] != true || int(out["checked"].(float64)) != want {
			t.Fatalf("%s: %d %v, want %d checked", step, status, out, want)
		}
	}
	audit := func() {
		t.Helper()
		if err := l.s.Store.Audit(0, "zz", "zz.test", "zz", "1", map[string]any{"n": 1}); err != nil {
			t.Fatal(err)
		}
	}
	audit()
	audit()
	old := l.count("SELECT COUNT(*) FROM audit_logs")
	l.exec("UPDATE audit_logs SET created_at=created_at - INTERVAL 40 DAY")
	audit()
	if n, err := l.s.Store.PruneAudit(0); n != 0 || err != nil {
		t.Fatalf("0 days deleted %d entries, %v", n, err)
	}
	if n, err := l.s.Store.PruneAudit(30); int(n) != old || err != nil {
		t.Fatalf("deleted %d of %d old entries, %v", n, old, err)
	}
	verified("after the cut", 1)
	audit()
	verified("an entry after the cut", 2)
	// A changed entry is still found.
	l.exec("UPDATE audit_logs SET action='zz.other' ORDER BY id DESC LIMIT 1")
	if _, out := admin.call("GET", "/api/audit/verify", nil); out["ok"] != false {
		t.Errorf("a changed entry passed the check: %v", out)
	}
	// Every entry too old: the next one chains to the last that was deleted.
	l.exec("UPDATE audit_logs SET action='zz.test' ORDER BY id DESC LIMIT 1")
	l.exec("UPDATE audit_logs SET created_at=created_at - INTERVAL 40 DAY")
	if _, err := l.s.Store.PruneAudit(30); err != nil || l.count("SELECT COUNT(*) FROM audit_logs") != 0 {
		t.Fatalf("not every old entry went: %v", err)
	}
	verified("empty log", 0)
	audit()
	verified("first entry of an emptied log", 1)
}

// TestSampleHangingServerLive: a server whose agent hangs costs the others neither their sample nor
// much time, and is not asked again while its answer is out.
func TestSampleHangingServerLive(t *testing.T) {
	l := newLive(t)
	release := make(chan struct{})
	var asked atomic.Int32
	hung := fakeAgent(t, func(op string, _ map[string]any) (map[string]any, error) {
		if op == "metrics.snapshot" {
			asked.Add(1)
			<-release
		}
		return map[string]any{}, nil
	})
	fine := fakeAgent(t, func(string, map[string]any) (map[string]any, error) {
		return map[string]any{"cpuPct": 7.0, "memoryUsedMb": 10.0, "memoryTotalMb": 100.0}, nil
	})
	t.Cleanup(func() { close(release) })
	node := func(name, endpoint string) int64 {
		return l.exec("INSERT INTO nodes(name,hostname,role,endpoint,status,address,web_stack,joined_at) VALUES (?,?,'all',?,'online','8.8.8.8','apache',UTC_TIMESTAMP(3))", name, name+".example", endpoint)
	}
	first, second := node("zz-hang", hung), node("zz-fine", fine) // the one that hangs is asked first
	l.exec("UPDATE monitor_settings SET enabled=1 WHERE id=1")
	wait := metricssched.SnapshotWait
	metricssched.SnapshotWait = 500 * time.Millisecond
	t.Cleanup(func() { metricssched.SnapshotWait = wait })
	for round := 1; round <= 2; round++ {
		began := time.Now()
		if err := metricssched.Collect(l.s.Store.DB); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(began); took > 5*time.Second {
			t.Errorf("round %d waited %s for the server that hangs", round, took)
		}
		if l.count("SELECT COUNT(*) FROM metric_samples WHERE node_id=?", second) != round || l.count("SELECT COUNT(*) FROM metric_samples WHERE node_id=?", first) != 0 {
			t.Errorf("round %d: the server that answers has no sample of it, or the other has one", round)
		}
	}
	if asked.Load() != 1 {
		t.Errorf("the server that hangs was asked %d times, want once", asked.Load())
	}
}

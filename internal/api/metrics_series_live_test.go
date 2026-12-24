package api

import (
	"strings"
	"testing"
	"time"

	"otonopanel/v3/internal/security"
)

// TestMetricSeriesLive: the points of the charts, and what Home says about a server that is down.
// Database as in access_live_test.go.
func TestMetricSeriesLive(t *testing.T) {
	l := newLive(t)
	node := l.exec("INSERT INTO nodes(name,hostname,role,endpoint,status) VALUES ('zz-chart','c.example','edge','x','online')")
	l.exec("DELETE FROM metric_samples")
	l.exec("DELETE FROM monitor_events")
	// Four samples a minute apart, 60 MB received between two of them, then a restart (the count begins again).
	start := time.Now().UTC().Truncate(time.Second).Add(-13 * time.Minute)
	for i, rx := range []int{1000, 1060, 1120, 5} {
		l.exec(`INSERT INTO metric_samples(node_id,cpu_pct,memory_used_mb,memory_total_mb,load1,disk_used_pct,disk_free_mb,net_rx_mb,net_tx_mb,uptime_seconds,created_at)
			VALUES (?,50,500,1000,1,40,1,?,0,1,?)`, node, rx, start.Add(time.Duration(i)*time.Minute))
	}
	admin := l.browser()
	admin.userPort = false
	if admin.login("admin", testPassword) != 200 {
		t.Fatal("the administrator could not sign in")
	}
	for _, hours := range []string{"1", "24", "168", "720"} {
		out := admin.want(200, "GET", "/api/metrics/series?hours="+hours, nil)
		points := out["items"].(map[string]any)[security.Itoa(node)].([]any)
		rates := 0
		for _, raw := range points {
			p := raw.(map[string]any)
			if p["cpu"].(float64) != 50 || p["memory"].(float64) != 50 || p["disk"].(float64) != 40 {
				t.Errorf("%s h: %v", hours, p)
			}
			if at := p["t"].(float64); at < out["from"].(float64) || at > out["to"].(float64) || int64(at-out["from"].(float64))%int64(out["step"].(float64)) != 0 {
				t.Errorf("%s h: a point outside the steps of the chart: %v of %v", hours, at, out)
			}
			if v, ok := p["received"].(float64); ok {
				rates++
				if v < 1020 || v > 1028 { // 60 MB in 60 seconds
					t.Errorf("%s h: received %v KB a second", hours, v)
				}
			}
		}
		if rates == 0 {
			t.Errorf("%s h: no network rate: %v", hours, points)
		}
	}
	if out := admin.want(200, "GET", "/api/server/problems", nil); len(out["items"].([]any)) != 0 {
		t.Errorf("problems of healthy servers: %v", out)
	}
	// Down, with monitoring off: Home says so all the same, and once only when the event is there too.
	l.exec("UPDATE nodes SET status='offline' WHERE id=?", node)
	for range 2 {
		out := admin.want(200, "GET", "/api/server/problems", nil)
		if items := out["items"].([]any); len(items) != 1 || !strings.Contains(toText(items[0]), "zz-chart") || out["online"].(float64) != out["servers"].(float64)-1 {
			t.Errorf("a server that is down: %v", out)
		}
		l.exec("INSERT INTO monitor_events(node_id,severity,kind,message) VALUES (?,'critical','offline','the server does not answer the panel')", node)
	}
	l.account("zzchart")
	owner := l.signedIn("zzchart", testPassword)
	for _, path := range []string{"/api/metrics/series", "/api/server/problems"} {
		if status, _ := owner.call("GET", path, nil); status != 403 && status != 404 {
			t.Errorf("an account owner reads %s: %d", path, status)
		}
	}
}

package metricssched

import (
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

// TestDocrootAlertLive: the event always says which sites are refused now, and the mail about it goes
// out at most once an hour. It needs a scratch database (name starts with zz).
func TestDocrootAlertLive(t *testing.T) {
	dsn := os.Getenv("OTONO_TEST_DSN")
	if dsn == "" {
		t.Skip("OTONO_TEST_DSN not set")
	}
	if !strings.Contains(dsn, "/zz") {
		t.Fatal("OTONO_TEST_DSN must name a database that starts with zz")
	}
	st, err := store.Open(config.Config{DSN: dsn, AdminPassword: os.Getenv("OTONO_ADMIN_PASSWORD")})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var node int64
	if err := st.DB.QueryRow("SELECT MIN(id) FROM nodes").Scan(&node); err != nil {
		t.Fatal(err)
	}
	mails := []string{}
	send := sendNotification
	sendNotification = func(_ *sql.DB, _, message string) { mails = append(mails, message) }
	defer func() { sendNotification = send }()
	check := func(step string, wantMails int, wantEvent string) {
		t.Helper()
		var open, all int
		var text sql.NullString
		if err := st.DB.QueryRow("SELECT COUNT(*),COALESCE(SUM(resolved_at IS NULL),0),MAX(IF(resolved_at IS NULL,message,NULL)) FROM monitor_events WHERE node_id=? AND kind='docroot'", node).Scan(&all, &open, &text); err != nil {
			t.Fatal(err)
		}
		if len(mails) != wantMails || text.String != wantEvent || open > 1 {
			t.Errorf("%s: mails %q, want %d; %d open, event %q, want %q", step, mails, wantMails, open, text.String, wantEvent)
		}
	}
	docrootAlert(st.DB, node, "a.test")
	check("first", 1, "a.test")
	docrootAlert(st.DB, node, "a.test")
	check("same again", 1, "a.test")
	docrootAlert(st.DB, node, "a.test, b.test")
	check("changed within the hour", 1, "a.test, b.test")
	// Closed and opened again: still the same hour.
	resolve(st.DB, node, "docroot")
	delete(docrootUnsent, node)
	check("closed", 1, "")
	docrootAlert(st.DB, node, "c.test")
	check("opened again within the hour", 1, "c.test")
	docrootMailed[node] = time.Now().Add(-time.Hour)
	docrootAlert(st.DB, node, "c.test")
	check("the hour is over", 2, "c.test")
	docrootMailed[node] = time.Now().Add(-time.Hour)
	docrootAlert(st.DB, node, "c.test")
	check("nothing new", 2, "c.test")
}

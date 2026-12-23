package worker

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

// TestSetupLive: the setup job with a stand-in agent: a failed step is named and can be tried again, and
// each choice leaves the panel as it should. It needs an empty scratch database whose name starts with zz.
func TestSetupLive(t *testing.T) {
	dsn := os.Getenv("OTONO_TEST_DSN")
	if dsn == "" {
		t.Skip("OTONO_TEST_DSN not set")
	}
	if !strings.Contains(dsn, "/zz") {
		t.Fatal("OTONO_TEST_DSN must name a database that starts with zz")
	}
	st, err := store.Open(config.Config{DSN: dsn, AdminPassword: os.Getenv("OTONO_ADMIN_PASSWORD"), PanelOnly: true, Setup: true, AccountServers: "10.0.0.7", OpenDNS: true})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	setup, err := st.LoadSetup()
	if err != nil || setup.Status != store.SetupOpen || !st.PanelOnly() {
		t.Fatalf("a new panel: %+v (%v)", setup, err)
	}
	if open, _ := st.Setting(store.OpenDNSKey, false).(bool); !open {
		t.Error("--dns=local was not kept")
	}

	var mu sync.Mutex
	var calls []string
	fails := map[string]bool{"server.hosting": true}
	socket := filepath.Join(t.TempDir(), "a.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(conn).ReadBytes('\n')
			var req struct{ Op string }
			_ = json.Unmarshal(line, &req)
			mu.Lock()
			calls = append(calls, req.Op)
			out := map[string]any{"ok": true, "result": map[string]any{"notes": []string{}, "addresses": []any{map[string]string{"address": "10.0.0.1"}, map[string]string{"address": "198.51.100.1"}}}}
			if fails[req.Op] {
				out = map[string]any{"ok": false, "error": "no mirror answered"}
			}
			mu.Unlock()
			_ = json.NewEncoder(conn).Encode(out)
			conn.Close()
		}
	}()
	if _, err := st.DB.Exec("UPDATE nodes SET endpoint=?", "unix://"+socket); err != nil {
		t.Fatal(err)
	}
	lookup := lookupDNS
	defer func() { lookupDNS = lookup }()
	lookupDNS = func(string) ([]string, error) { return nil, errors.New("no such host") }

	w := &Worker{Store: st}
	run := func(c store.SetupChoices) (store.Setup, string) {
		t.Helper()
		mu.Lock()
		calls = nil
		mu.Unlock()
		if err := st.SetSetting(store.SetupKey, store.Setup{Status: store.SetupRunning, Choices: c}); err != nil {
			t.Fatal(err)
		}
		res, err := st.DB.Exec("INSERT INTO jobs(type,status,payload) VALUES ('panel.setup','running','{}')")
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		w.jobPanelSetup(&job{worker: w, id: id, kind: "panel.setup", log: &jobLog{db: st.DB, id: id}})
		got, err := st.LoadSetup()
		if err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		return got, strings.Join(calls, " ")
	}
	steps := func(s store.Setup) (out string) {
		for _, step := range s.Steps {
			out += step.Status + " "
		}
		return out
	}
	hostingJobs := func(where string) (n int) {
		_ = st.DB.QueryRow("SELECT COUNT(*) FROM " + where).Scan(&n)
		return n
	}

	all := store.SetupChoices{Mode: "all", DNS: "accounts", Hostname: "panel.example.com"}
	got, asked := run(all)
	if got.Status != store.SetupFailed || steps(got) != "done failed waiting waiting " || !strings.Contains(got.Steps[1].Note, "no mirror") || !st.PanelOnly() {
		t.Errorf("a step that fails: %+v", got)
	}
	if asked != "network.hostname server.hosting" {
		t.Errorf("asked: %s", asked)
	}
	fails = map[string]bool{}
	got, asked = run(all)
	if got.Status != store.SetupDone || steps(got) != "done done done done " || asked != "network.hostname server.hosting dns.public network.info" {
		t.Errorf("tried again: %+v; asked %s", got, asked)
	}
	if hostingJobs("nodes WHERE is_local=1 AND role='edge' AND new_accounts=1") != 1 {
		t.Error("the server does not take accounts")
	}
	if !strings.Contains(got.Steps[3].Note, "does not point") || !strings.Contains(got.Steps[3].Note, "198.51.100.1") || hostingJobs("jobs WHERE type='ssl.hostname'") != 0 {
		t.Errorf("a name without a DNS record: %q", got.Steps[3].Note)
	}
	lookupDNS = func(string) ([]string, error) { return []string{"198.51.100.1"}, nil }
	if got, _ = run(all); got.Status != store.SetupDone || hostingJobs("jobs WHERE type='ssl.hostname'") != 1 {
		t.Errorf("a name that points here gets its certificate: %+v", got)
	}

	if _, err := st.DB.Exec("UPDATE nodes SET role='panel',new_accounts=0"); err != nil {
		t.Fatal(err)
	}
	got, asked = run(store.SetupChoices{Mode: "panel", DNS: "separate", DNSServers: []string{"198.51.100.20"}})
	open, _ := st.Setting(store.OpenDNSKey, false).(bool)
	if got.Status != store.SetupDone || asked != "" || open || !st.PanelOnly() {
		t.Errorf("the panel only: %+v; asked %q, port 53 opens: %v", got, asked, open)
	}
}

package worker

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/containers"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// TestContainerRestoreLive: the containers of a backup come back in an account that has none, without
// their secrets, and never past what the form allows. An empty scratch database (name with zz).
func TestContainerRestoreLive(t *testing.T) {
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
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("ab", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := security.LoadTOTPKey(keyFile); err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) int64 {
		t.Helper()
		res, err := st.DB.Exec(query, args...)
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	count := func(query string, args ...any) (n int) {
		t.Helper()
		if err := st.DB.QueryRow(query, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return n
	}
	user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzcont','zzcont@outside.example','x','account','active')")
	account := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT ?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),'zzcont.test','zzcont','/home/zzcont','active'", user)
	w := &Worker{Store: st}
	save := func(name, secret string, link int64) int64 {
		t.Helper()
		f := ContainerForm{Spec: containers.Spec{Name: name, Image: "docker.io/library/nginx:1", Port: 80, MemoryMB: 256, CPUPct: 50}, LinkAppID: link}
		if secret != "" {
			f.Env = []containers.Env{{Name: "KEY", Value: secret, Secret: true}}
		}
		id, err := SaveContainer(st, account, 0, f, false)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	back := save("back", "", 0)
	save("front", "hidden-value", back)
	if _, err := SaveContainer(st, account, 0, ContainerForm{Spec: containers.Spec{Name: "third", Image: "docker.io/a/b:1", Port: 80, MemoryMB: 64, CPUPct: 1}}, true); err == nil {
		t.Error("a third container fits in a package for two")
	}
	if c, err := loadContainer(st, back); err != nil || c.HostPort < 30000 {
		t.Error(c, err)
	}
	saved := w.backupContainers(account)
	if len(saved) != 2 {
		t.Fatal(saved)
	}
	exec("DELETE FROM app_services WHERE account_id=?", account)
	exec("DELETE FROM jobs")

	if notes := w.restoreContainers(account, saved); len(notes) != 1 || count("SELECT COUNT(*) FROM app_containers") != 0 {
		t.Error("restored while containers are off", notes)
	}
	_ = st.SetSetting("containers.enabled", true)
	exec("INSERT INTO feature_items(list_id,feature_key,enabled) SELECT id,'containers',1 FROM feature_lists ON DUPLICATE KEY UPDATE enabled=1")
	exec("UPDATE feature_lists SET global_disabled=0")
	exec("UPDATE packages SET feature_list_id=(SELECT MIN(id) FROM feature_lists)") // no list: containers are off
	notes := w.restoreContainers(account, saved)
	if len(notes) != 1 || !strings.Contains(notes[0], "secret") {
		t.Error(notes)
	}
	if count("SELECT COUNT(*) FROM app_services WHERE name='back' AND status='queued'") != 1 || count("SELECT COUNT(*) FROM app_services WHERE name='front' AND status='stopped'") != 1 || count("SELECT COUNT(*) FROM jobs WHERE type='container.deploy'") != 1 {
		t.Error("the states after the restore are wrong")
	}
	if count("SELECT COUNT(*) FROM app_containers c JOIN app_services s ON s.id=c.link_app_id WHERE s.name='back'") != 1 {
		t.Error("the connection is gone")
	}
	// A second restore changes no settings; a hostile record brings nothing.
	if notes := w.restoreContainers(account, []any{saved[0], map[string]any{"name": "x", "image": "evil.example/a/b", "containerPort": 80, "memoryMb": 64, "cpuPct": 1}}); len(notes) != 1 || count("SELECT COUNT(*) FROM app_containers") != 2 {
		t.Error(notes)
	}
}

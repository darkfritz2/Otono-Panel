package worker

import (
	"fmt"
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
	exec("UPDATE nodes SET containers=1")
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
	// The server was installed again: containers are off there, and nothing may still show as running.
	exec("UPDATE nodes SET containers=0")
	exec("UPDATE app_services SET status='active' WHERE name='back'")
	if notes := w.restoreContainers(account, saved); len(notes) != 1 || count("SELECT COUNT(*) FROM app_services WHERE name='back' AND status='failed' AND last_error<>''") != 1 || count("SELECT COUNT(*) FROM app_services WHERE name='front' AND status='stopped'") != 1 {
		t.Error("the states after a restore with containers off are wrong", notes)
	}
	exec("UPDATE nodes SET containers=1")
	exec("UPDATE app_services SET status='queued',last_error='' WHERE name='back'")
	// The login of a private registry: opened for the order only, and restored without its password.
	exec("DELETE FROM app_services WHERE account_id=?", account)
	exec("DELETE FROM jobs")
	_ = st.SetSetting("containers.registries", "docker.io")
	private := map[string]any{"name": "priv", "image": "ghcr.io/acme/shop:1", "containerPort": 80, "memoryMb": 64, "cpuPct": 5, "registryUser": "robot"}
	if notes := w.restoreContainers(account, []any{private}); len(notes) != 1 || count("SELECT COUNT(*) FROM container_registries") != 0 {
		t.Error("a private registry came back while they are off", notes)
	}
	_ = st.SetSetting("containers.private_registries", true)
	if notes := w.restoreContainers(account, []any{private}); len(notes) != 1 || !strings.Contains(notes[0], "login for the registry ghcr.io") {
		t.Error(notes)
	}
	if count("SELECT COUNT(*) FROM app_services WHERE name='priv' AND status='stopped'") != 1 || count("SELECT COUNT(*) FROM container_registries WHERE username='robot' AND secret=''") != 1 || count("SELECT COUNT(*) FROM jobs") != 0 {
		t.Error("the container must wait for its login")
	}
	order := func() (map[string]any, error) {
		o := map[string]any{"image": "ghcr.io/acme/shop:1"}
		return o, addLogin(st, account, o)
	}
	if _, err := order(); err == nil {
		t.Error("starts without the password")
	}
	if _, err := SaveRegistryLogin(st, account, containers.Login{Registry: "ghcr.io", Username: "robot2", Password: "hidden-value"}); err != nil { // looks the name up
		t.Fatal(err)
	}
	if o, err := order(); err != nil || o["registryLogin"].(*containers.Login).Password != "hidden-value" || o["panelAddresses"] == nil {
		t.Error(o, err)
	}
	if record := fmt.Sprint(w.backupContainers(account)); strings.Contains(record, "hidden-value") || !strings.Contains(record, "robot2") {
		t.Error(record)
	}
	if o := (map[string]any{"image": "docker.io/library/nginx:1"}); addLogin(st, account, o) != nil || len(o) != 1 {
		t.Error("the login goes with another registry's image", o)
	}
	exec("UPDATE nodes SET address='192.0.2.7'")
	if list, err := panelAddresses(st); err != nil || !strings.Contains(strings.Join(list, " "), "192.0.2.7") {
		t.Error(list, err)
	}
	_ = st.SetSetting("containers.private_registries", false)
	if _, err := order(); err == nil {
		t.Error("the login is used while private registries are off")
	}
	exec("DELETE FROM app_services WHERE account_id=?", account)
	_ = w.restoreContainers(account, saved)
	// A second restore changes no settings; a hostile record brings nothing.
	if notes := w.restoreContainers(account, []any{saved[0], map[string]any{"name": "x", "image": "evil.example/a/b", "containerPort": 80, "memoryMb": 64, "cpuPct": 1}}); len(notes) != 1 || count("SELECT COUNT(*) FROM app_containers") != 2 {
		t.Error(notes)
	}
}

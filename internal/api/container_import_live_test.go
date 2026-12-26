package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/worker"
)

// TestContainerImportLive: private registries and compose files through the API on a scratch
// database. It looks ghcr.io up in the DNS and connects to nothing. OTONO_TEST_DSN as in
// access_live_test.go.
func TestContainerImportLive(t *testing.T) {
	l := newLive(t)
	defer l.exec("DELETE FROM accounts")
	defer l.exec("DELETE FROM settings WHERE setting_key LIKE 'containers.%'")
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("ab", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := security.LoadTOTPKey(keyFile); err != nil {
		t.Fatal(err)
	}
	accountID, _ := l.account("zzrone")
	otherID, _ := l.account("zzrtwo")
	one, two := l.signedIn("zzrone", testPassword), l.signedIn("zzrtwo", testPassword)
	admin := l.browser()
	admin.userPort = false
	if status := admin.login("admin", testPassword); status != 200 {
		t.Fatal("admin sign-in", status)
	}
	const path = "/api/account/containers"
	if err := l.s.Store.SetSetting("containers.enabled", true); err != nil {
		t.Fatal(err)
	}
	l.exec("DELETE FROM feature_items WHERE feature_key='containers'")
	l.exec("INSERT INTO feature_items(list_id,feature_key,enabled) SELECT id,'containers',1 FROM feature_lists WHERE global_disabled=0")
	l.exec("DELETE FROM container_limits")
	l.exec("INSERT INTO container_limits(package_id,max_apps,memory_mb,cpu_pct) SELECT id,3,1024,200 FROM packages")
	login := func(registry string) map[string]any {
		return map[string]any{"registry": registry, "username": "robot", "password": "hidden-value"}
	}
	form := map[string]any{"name": "web", "image": "ghcr.io:443/acme/shop:1", "containerPort": 80, "memoryMb": 256, "cpuPct": 50}

	// Off until the administrator turns them on.
	one.want(409, "POST", path+"/registries", login("ghcr.io"))
	one.want(403, "PUT", "/api/server/containers", map[string]any{"privateRegistries": true})
	admin.want(200, "PUT", "/api/server/containers", map[string]any{"registries": "docker.io", "privateRegistries": true})
	if admin.want(200, "GET", "/api/server/containers", nil)["privateRegistries"] != true {
		t.Error("the switch was not stored")
	}
	for _, bad := range []string{"localhost", "127.0.0.1", "[::1]", "ghcr.io:5000", "db.internal", "https://ghcr.io", ""} {
		one.want(400, "POST", path+"/registries", login(bad))
	}
	one.want(400, "POST", path, form) // no login yet
	id := idOf(one.want(200, "POST", path+"/registries", login("GHCR.io:443")))
	if again := idOf(one.want(200, "POST", path+"/registries", login("ghcr.io"))); again != id {
		t.Error("a second login for one registry", id, again)
	}
	text := toText(one.want(200, "GET", path, nil))
	if strings.Contains(text, "hidden-value") || !strings.Contains(text, "ghcr.io") || !strings.Contains(text, "robot") {
		t.Error(text)
	}
	if l.count("SELECT COUNT(*) FROM container_registries WHERE secret<>'' AND secret NOT LIKE '%hidden-value%'") != 1 {
		t.Error("the password is not sealed")
	}
	// Nobody else has it.
	two.want(400, "POST", path, form)
	two.want(404, "DELETE", path+"/registries/"+id, nil)
	if text := toText(two.want(200, "GET", path, nil)["logins"]); text != "[]" {
		t.Error(text)
	}

	web := idOf(one.want(202, "POST", path, form))
	out := one.want(409, "DELETE", path+"/registries/"+id, nil)
	if errorCode(out) != "in_use" || !strings.Contains(toText(out), "web") {
		t.Error(out)
	}
	if l.count("SELECT COUNT(*) FROM jobs WHERE payload LIKE '%hidden-value%'") != 0 || l.count("SELECT COUNT(*) FROM audit_logs WHERE metadata LIKE '%hidden-value%'") != 0 {
		t.Error("the password is in a job or in the audit log")
	}
	l.exec("DELETE FROM app_services WHERE id=?", web)
	one.want(200, "DELETE", path+"/registries/"+id, nil)
	one.want(404, "DELETE", path+"/registries/"+id, nil)

	// A compose file: shown first, then made as a whole or not at all.
	const file = "services:\n  web:\n    image: nginx:1\n    ports: ['8080:80']\n    depends_on: [db]\n    environment: {DB_PASSWORD: compose-secret, DB_HOST: db}\n  db:\n    image: postgres:16\n    expose: [5432]\n    mem_limit: 512m\n"
	compose := func(text string, create bool) map[string]any {
		return map[string]any{"compose": text, "create": create}
	}
	l.exec("DELETE FROM jobs")
	plan := one.want(200, "POST", path+"/compose", compose(file, false))
	if text := toText(plan); plan["problem"] != "" || strings.Contains(text, "compose-secret") || !strings.Contains(text, "docker.io/library/postgres:16") || !strings.Contains(text, "do not work as host names") {
		t.Error(text)
	}
	if l.count("SELECT COUNT(*) FROM app_services") != 0 {
		t.Error("the preview stored something")
	}
	one.want(400, "POST", path+"/compose", compose(strings.Replace(file, "depends_on: [db]", "privileged: true", 1), true))
	big := strings.Replace(file, "512m", "900m", 1)
	if plan := one.want(200, "POST", path+"/compose", compose(big, false)); !strings.Contains(toText(plan["problem"]), "memory") {
		t.Error(plan)
	}
	one.want(400, "POST", path+"/compose", compose(big, true))
	one.want(400, "POST", path+"/compose", compose(strings.Replace(file, "nginx:1", "evil.example/a:1", 1), true))
	if l.count("SELECT COUNT(*) FROM app_services") != 0 || l.count("SELECT COUNT(*) FROM jobs") != 0 {
		t.Error("a refused file left something")
	}
	one.want(202, "POST", path+"/compose", compose(file, true))
	if l.count("SELECT COUNT(*) FROM app_containers c JOIN app_services s ON s.id=c.app_id JOIN app_services l ON l.id=c.link_app_id WHERE s.name='web' AND l.name='db' AND s.account_id=?", accountID) != 1 ||
		l.count("SELECT COUNT(*) FROM jobs a JOIN jobs b ON b.id>a.id WHERE JSON_VALUE(a.payload,'$.appId')=(SELECT id FROM app_services WHERE name='db') AND JSON_VALUE(b.payload,'$.appId')=(SELECT id FROM app_services WHERE name='web')") != 1 ||
		l.count("SELECT COUNT(*) FROM app_containers WHERE env LIKE '%compose-secret%'") != 0 {
		t.Error("the containers of the file are wrong")
	}
	one.want(400, "POST", path+"/compose", compose(file, true)) // the names are taken
	if l.count("SELECT COUNT(*) FROM app_services WHERE account_id=?", otherID) != 0 || len(worker.ContainerRegistries(l.s.Store)) != 1 {
		t.Error("something reached another account")
	}
}

package api

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"otonopanel/v3/internal/security"
)

// TestContainersLive: the whole way of a container through the API on a scratch database, with a
// stand-in for the agent. OTONO_TEST_DSN as in access_live_test.go.
func TestContainersLive(t *testing.T) {
	l := newLive(t)
	defer l.exec("DELETE FROM accounts")
	l.exec("DELETE FROM container_limits")
	defer l.exec("DELETE FROM settings WHERE setting_key LIKE 'containers.%'")
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("ab", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := security.LoadTOTPKey(keyFile); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	calls := []string{}
	socket := filepath.Join(t.TempDir(), "a.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			var req struct {
				Op      string
				Payload map[string]any
			}
			_ = json.Unmarshal([]byte(line), &req)
			mu.Lock()
			calls = append(calls, req.Op+" "+toText(req.Payload["action"])+" "+toText(req.Payload["name"])+" "+toText(req.Payload["deleteData"]))
			mu.Unlock()
			_, _ = c.Write([]byte(`{"ok":true,"result":{"memoryAvailableMb":1500,"installed":true}}` + "\n"))
			c.Close()
		}
	}()
	accountID, _ := l.account("zzcone")
	_, _ = l.account("zzctwo")
	l.exec("UPDATE nodes SET endpoint=?", "unix://"+socket)
	one, two := l.signedIn("zzcone", testPassword), l.signedIn("zzctwo", testPassword)
	admin := l.browser()
	admin.userPort = false
	if status := admin.login("admin", testPassword); status != 200 {
		t.Fatal("admin sign-in", status)
	}

	const path = "/api/account/containers"
	form := func(change func(map[string]any)) map[string]any {
		f := map[string]any{"name": "web", "image": "docker.io/library/nginx", "containerPort": 80, "memoryMb": 256, "cpuPct": 50, "domain": "zzcone.test",
			"env":     []any{map[string]any{"name": "KEY", "value": "hidden-value", "secret": true}, map[string]any{"name": "MODE", "value": "plain"}},
			"volumes": []any{map[string]any{"folder": "data", "path": "/data"}}}
		if change != nil {
			change(f)
		}
		return f
	}

	// Off for the server, then off in the feature list, then on.
	one.want(409, "POST", path, form(nil))
	one.want(403, "PUT", "/api/server/containers", map[string]any{"registries": "evil.example"})
	// The switch is per server: another server's says nothing about this one.
	other := l.exec("INSERT INTO nodes(name,hostname,role,endpoint,status,address,containers) VALUES ('zzcnode','zzcnode.example','edge',?,'online','8.8.4.4',1)", "unix://"+socket)
	defer l.exec("DELETE FROM nodes WHERE name='zzcnode'")
	onOther := "/api/server/containers?node=" + security.Itoa(other)
	one.want(409, "POST", path, form(nil))
	if here, there := admin.want(200, "GET", "/api/server/containers", nil), admin.want(200, "GET", onOther, nil); here["enabled"] != false || there["enabled"] != true {
		t.Error(here["enabled"], there["enabled"])
	}
	l.exec("UPDATE nodes SET containers=1 WHERE is_local=1")
	defer l.exec("UPDATE nodes SET containers=0")
	l.exec("UPDATE feature_items SET enabled=0 WHERE feature_key='containers'")
	one.want(403, "POST", path, form(nil))
	one.want(403, "GET", path, nil)
	l.exec("DELETE FROM feature_items WHERE feature_key='containers'")
	one.want(403, "GET", path, nil) // no row counts as off
	l.exec("INSERT INTO feature_items(list_id,feature_key,enabled) SELECT id,'containers',1 FROM feature_lists WHERE global_disabled=0")

	for name, change := range map[string]func(map[string]any){
		"registry":         func(f map[string]any) { f["image"] = "evil.example/a/b" },
		"over the memory":  func(f map[string]any) { f["memoryMb"] = 1025 },
		"over the CPU":     func(f map[string]any) { f["cpuPct"] = 101 },
		"someone's domain": func(f map[string]any) { f["domain"] = "zzctwo.test" },
		"ollama on domain": func(f map[string]any) { f["image"] = "docker.io/ollama/ollama" },
		"empty secret":     func(f map[string]any) { f["env"] = []any{map[string]any{"name": "KEY", "secret": true}} },
		"folder outside":   func(f map[string]any) { f["volumes"] = []any{map[string]any{"folder": "../x", "path": "/x"}} },
	} {
		if status, out := one.call("POST", path, form(change)); status != 400 {
			t.Errorf("%s: %d %v", name, status, out)
		}
	}
	// More than the server has free: refused before anything is stored.
	l.exec("INSERT INTO container_limits(package_id,max_apps,memory_mb,cpu_pct) SELECT id,5,16384,400 FROM packages")
	out := one.want(409, "POST", path, map[string]any{"name": "big", "template": "ollama", "image": "docker.io/ollama/ollama", "containerPort": 11434, "memoryMb": 4096, "cpuPct": 100})
	if errorCode(out) != "not_enough_memory" {
		t.Error(out)
	}
	if n := l.count("SELECT COUNT(*) FROM app_services"); n != 0 {
		t.Fatal("a refused container was stored")
	}

	web := idOf(one.want(202, "POST", path, form(nil)))
	if text := toText(one.want(200, "GET", path, nil)); strings.Contains(text, "hidden-value") || !strings.Contains(text, "plain") || !strings.Contains(text, "docker.io/library/nginx:latest") {
		t.Error(text)
	}
	stored := func() (env string) {
		if err := l.s.Store.DB.QueryRow("SELECT env FROM app_containers WHERE app_id=?", web).Scan(&env); err != nil {
			t.Fatal(err)
		}
		return env
	}
	if strings.Contains(stored(), "hidden-value") || l.count("SELECT COUNT(*) FROM jobs WHERE payload LIKE '%hidden-value%'") != 0 || l.count("SELECT COUNT(*) FROM jobs WHERE type='container.deploy'") != 1 {
		t.Error("the secret is readable, or the job is missing", stored())
	}
	// Another account reaches none of it.
	for _, c := range [][2]string{{"PUT", ""}, {"DELETE", ""}, {"GET", "/logs"}, {"GET", "/usage"}} {
		two.want(404, c[0], path+"/"+web+c[1], form(nil))
	}
	two.want(404, "POST", path+"/"+web+"/action", map[string]any{"action": "stop"})
	if text := toText(two.want(200, "GET", path, nil)["items"]); text != "[]" {
		t.Error(text)
	}
	// While it starts nothing else is taken; then a change with an empty secret keeps the old value.
	one.want(409, "POST", path+"/"+web+"/action", map[string]any{"action": "restart"})
	one.want(409, "DELETE", path+"/"+web, nil)
	one.want(400, "POST", path, form(func(f map[string]any) { f["domain"] = "" }))   // the name
	one.want(409, "POST", path, form(func(f map[string]any) { f["name"] = "web2" })) // the domain
	l.exec("UPDATE app_services SET status='active'")
	change := form(func(f map[string]any) {
		f["name"], f["env"] = "other", []any{map[string]any{"name": "KEY", "value": "", "secret": true}}
	})
	one.want(202, "PUT", path+"/"+web, change)
	var env []struct{ Value string }
	_ = json.Unmarshal([]byte(stored()), &env)
	appID, _ := parseID64(web)
	if value, err := security.OpenTOTP(-(1<<40 + appID), env[0].Value); err != nil || value != "hidden-value" {
		t.Error("the secret was lost", err)
	}
	if l.count("SELECT COUNT(*) FROM app_services WHERE name='web'") != 1 {
		t.Error("the name must stay: it names the unit and the folder")
	}

	front := idOf(one.want(202, "POST", path, form(func(f map[string]any) { f["name"], f["domain"], f["linkAppId"] = "front", "", appID })))
	if l.count("SELECT COUNT(DISTINCT port) FROM app_services WHERE port BETWEEN 30000 AND 32767") != 2 {
		t.Error("two containers on one port")
	}
	l.exec("UPDATE app_services SET status='active'")
	one.want(409, "DELETE", path+"/"+web, nil) // front is connected to it
	one.want(202, "POST", path+"/"+web+"/action", map[string]any{"action": "stop"})
	one.want(409, "POST", path+"/"+web+"/action", map[string]any{"action": "restart"})
	one.want(202, "POST", path+"/"+web+"/action", map[string]any{"action": "update"})
	if l.count("SELECT COUNT(*) FROM jobs WHERE type='container.deploy' AND JSON_VALUE(payload,'$.action')='update'") != 1 {
		t.Error("no update job")
	}
	// The older app routes do not take a container.
	if text := toText(one.want(200, "GET", "/api/account/apps", nil)); strings.Contains(text, "front") {
		t.Error(text)
	}

	admin.want(409, "POST", "/api/server/containers", map[string]any{"action": "off"})
	noContainers := func() bool {
		targets, err := l.s.transferTargets(accountID)
		if err != nil || len(targets) != 1 {
			t.Fatal(targets, err)
		}
		return strings.Contains(strings.Join(targets[0].Problems, " "), "Containers are off")
	}
	if noContainers() {
		t.Error("a server with containers on is refused")
	}
	admin.want(202, "POST", onOther, map[string]any{"action": "off"}) // the containers are on the first server
	if l.count("SELECT COUNT(*) FROM nodes WHERE containers=1") != 1 || !noContainers() {
		t.Error("off for one server is wrong")
	}
	admin.want(202, "POST", onOther, map[string]any{"action": "on"})
	admin.want(409, "POST", onOther, map[string]any{"action": "on"})
	if l.count("SELECT COUNT(*) FROM jobs WHERE type='container.install' AND JSON_VALUE(payload,'$.nodeId')=?", other) != 1 {
		t.Error("the installation does not name its server")
	}
	admin.want(409, "POST", onOther, map[string]any{"action": "off"}) // the job would turn them on again
	l.exec("UPDATE nodes SET role='dns' WHERE id=?", other)
	l.exec("DELETE FROM jobs WHERE type='container.install'")
	admin.want(409, "POST", onOther, map[string]any{"action": "on"})
	admin.want(400, "PUT", "/api/server/containers", map[string]any{"registries": "http://x/"})
	admin.want(200, "PUT", "/api/server/containers", map[string]any{"registries": "quay.io", "packages": []any{}})
	if server := admin.want(200, "GET", "/api/server/containers", nil); server["registries"] != "quay.io" || len(server["packages"].([]any)) == 0 {
		t.Error(server)
	}
	if text := toText(admin.want(200, "GET", "/api/admin/containers?accountId="+security.Itoa(accountID), nil)["items"]); !strings.Contains(text, "front") {
		t.Error(text)
	}

	one.want(200, "DELETE", path+"/"+front+"?data=delete", nil)
	l.exec("UPDATE app_services SET status='active'")
	one.want(200, "DELETE", path+"/"+web, nil)
	mu.Lock()
	defer mu.Unlock()
	if text := strings.Join(calls, "\n"); !strings.Contains(text, `container.control "delete" "front" true`) || !strings.Contains(text, `container.control "delete" "web" false`) || !strings.Contains(text, `container.control "stop" "web"`) {
		t.Error(text)
	}
	if l.count("SELECT COUNT(*) FROM app_containers") != 0 {
		t.Error("rows stay after the delete")
	}
}

func parseID64(text string) (int64, error) { return strconv.ParseInt(text, 10, 64) }

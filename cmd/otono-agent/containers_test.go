package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"otonopanel/v3/internal/containers"
)

func testContainer() containerOrder {
	return containerOrder{ID: 7, HostPort: 32767, Spec: containers.Spec{Name: "web", Image: "docker.io/library/nginx:1.27", Port: 80, MemoryMB: 256, CPUPct: 50,
		Env:     []containers.Env{{Name: "API_KEY", Value: "s3cret%n $x", Secret: true}},
		Volumes: []containers.Volume{{Folder: "data", Path: "/var/lib/data"}}}}
}

func TestContainerUnit(t *testing.T) {
	text, err := containerUnit(testContainer(), "alice", "/home2/alice", 1005)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"\nUser=alice\n", "\nGroup=alice\n", "\nSlice=user-1005.slice\n", "\nDelegate=yes\n", "\nMemoryMax=256M\n", "\nCPUQuota=50%\n", "\nEnvironment=PORT=32767\n",
		"\nLoadCredential=env:/etc/otono/containers/7.env\n", " --cap-drop=all ", " --security-opt=no-new-privileges ", " --pids-limit=512 ", " --cgroups=split ",
		" --publish=127.0.0.1:32767:80/tcp ", " --volume=/home2/alice/containers/web/data:/var/lib/data:Z ", " --user=0:0 ", " --network=pasta ", " --env-file=%d/env docker.io/library/nginx:1.27\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	for _, never := range []string{"s3cret", "API_KEY", "--privileged", "--network=host", "--device", "NoNewPrivileges=no", "seccomp=unconfined", "label=disable", "0.0.0.0"} {
		if strings.Contains(text, never) {
			t.Errorf("%q in the unit", never)
		}
	}
	if m := containerEnvRE.FindStringSubmatch(text); m == nil || m[1] != "/etc/otono/containers/7.env" {
		t.Error("the variables file is not found again", m)
	}
	if m := containerUIDRE.FindStringSubmatch(text); m == nil || m[1] != "1005" {
		t.Error("the runtime folder is not found again", m)
	}

	o := testContainer()
	o.RunAs, o.LinkPort = 1000, 30001
	text, err = containerUnit(o, "alice", "/home/alice", 1005)
	if err != nil || !strings.Contains(text, " --userns=keep-id:uid=1000,gid=1000 ") || !strings.Contains(text, " --network=pasta:-T,30001 ") || strings.Contains(text, "--user=0:0") {
		t.Error(err, text)
	}
	// Nothing systemd would read as a specifier, a variable or a second argument.
	for _, home := range []string{"/home/a b", "/home/a%n", "/home/$HOME", "/home/a\nUser=root", "/home/a;b", `/home/a"b`} {
		if _, err := containerUnit(o, "alice", home, 1005); err == nil {
			t.Errorf("home %q accepted", home)
		}
	}
}

func TestContainerEnvFile(t *testing.T) {
	got := containerEnvFile([]containers.Env{{Name: "A", Value: `x "y" #z`}, {Name: "B"}})
	if got != "A=x \"y\" #z\nB=\n" {
		t.Errorf("%q", got)
	}
}

func TestContainerSubIDs(t *testing.T) {
	text := "alice:524288:65536\nbob:589824:1000\n# note\n1005:700000:65536\nbroken\n"
	if has, next := subIDs(text, "alice"); !has || next != 765536 {
		t.Error(has, next)
	}
	if has, _ := subIDs(text, "bob"); has {
		t.Error("a short range counts as a full one")
	}
	if has, next := subIDs("", "bob"); has || next != 524288 {
		t.Error(has, next)
	}
	if got := renameSubIDText("al:1:2\nalice:3:4\n", "al", "new"); got != "new:1:2\nalice:3:4\n" {
		t.Errorf("%q", got)
	}
}

func TestContainerUsage(t *testing.T) {
	u := containerUsage("ActiveState=active\nMemoryCurrent=104857600\nCPUUsageNSec=2500000000\nTasksCurrent=9\nActiveEnterTimestamp=Mon 2026-01-05 10:00:00 UTC")
	if fmt.Sprint(u["state"], u["memoryMb"], u["cpuSeconds"], u["tasks"]) != "active100 2 9" {
		t.Error(u)
	}
	u = containerUsage("ActiveState=inactive\nMemoryCurrent=[not set]\nCPUUsageNSec=18446744073709551615")
	if fmt.Sprint(u["memoryMb"], u["cpuSeconds"]) != "0 0" {
		t.Error(u)
	}
}

func TestContainerRefusals(t *testing.T) {
	for name, payload := range map[string]map[string]any{
		"root":             {"username": "root", "homeDir": "/root", "name": "web", "action": "delete"},
		"root with a home": {"username": "root", "homeDir": "/home/root", "name": "web", "action": "delete"},
		"a home outside":   {"username": "alice", "homeDir": "/etc", "name": "web", "action": "stop"},
	} {
		if _, err := containerControl(payload); err == nil {
			t.Errorf("control: %s accepted", name)
		}
		if _, err := containerDeploy(payload); err == nil {
			t.Errorf("deploy: %s accepted", name)
		}
	}
}

// A move or a rename gives the unit the new home, and leaves the same path inside the image alone.
func TestContainerUnitNewHome(t *testing.T) {
	o := testContainer()
	o.Volumes[0].Path = "/home/node/.n8n"
	text, err := containerUnit(o, "node", "/home/node", 1005)
	if err != nil {
		t.Fatal(err)
	}
	got := appUnitHome(text, "/home/node", "/home2/node")
	if !strings.Contains(got, " --volume=/home2/node/containers/web/data:/home/node/.n8n:Z ") {
		t.Error(got)
	}
	if got := appUnitHome("WorkingDirectory=/home/al\nExecStart=/home/al/x /home/alice/y\n", "/home/al", "/home/bo"); got != "WorkingDirectory=/home/bo\nExecStart=/home/bo/x /home/alice/y\n" {
		t.Error(got)
	}
}

func TestContainerEnvTaken(t *testing.T) {
	dir := t.TempDir()
	text, err := containerUnit(testContainer(), "bob", "/home/bob", 1006)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "otono-app-bob-web.service"), []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	path := containerEnvDir + "/7.env"
	if !containerEnvTaken(dir, "otono-app-alice-web", path) {
		t.Error("another account's variables would be replaced")
	}
	if containerEnvTaken(dir, "otono-app-bob-web", path) || containerEnvTaken(dir, "otono-app-alice-web", containerEnvDir+"/8.env") {
		t.Error("its own file is refused")
	}
}

// account.rename holds serverToolMu around renameSubIDs: taking it again hung every rename, and
// after it every operation that needs the lock.
func TestRenameSubIDsUnderServerLock(t *testing.T) {
	serverToolMu.Lock()
	defer serverToolMu.Unlock()
	done := make(chan error, 1)
	go func() { done <- renameSubIDs("zz_no_such_user", "zz_no_such_user2") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("renameSubIDs waits for a lock its caller holds")
	}
}

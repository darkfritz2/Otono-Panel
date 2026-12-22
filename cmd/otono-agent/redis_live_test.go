package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestRedisAccountLive runs an account's Redis for real. OTONO_REDIS_LIVE is "<user>:on"
// (install the server if needed, turn Redis on and leave it running, so the caller can test
// a site against it) or "<user>:off" (turn it off and check nothing is left). The user is a
// throwaway panel account. Run as root; skipped without the variable.
func TestRedisAccountLive(t *testing.T) {
	username, step, ok := strings.Cut(os.Getenv("OTONO_REDIS_LIVE"), ":")
	if !ok {
		t.Skip("OTONO_REDIS_LIVE is not set")
	}
	sock := redisSocket(username)
	cli := strings.Replace(redisServer(), "-server", "-cli", 1)
	as := func(user string, args ...string) (string, error) {
		out, err := exec.Command("runuser", append([]string{"-u", user, "--", cli, "-s", sock}, args...)...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	if step == "off" {
		res, err := redisAccount(map[string]any{"action": "disable", "username": username})
		if err != nil || res["enabled"] != false {
			t.Fatalf("disable: %v %v", res, err)
		}
		for _, path := range []string{redisUnitPath(username), "/etc/systemd/system/" + redisMountUnit(username), sock, "/run/otono-redis/" + username} {
			if fileExists(path) {
				t.Errorf("%s is still there", path)
			}
		}
		if out, _ := exec.Command("findmnt", "-n", "/run/otono-redis/"+username).Output(); len(out) > 0 {
			t.Errorf("still mounted: %s", out)
		}
		return
	}
	res, err := redisServerOp(map[string]any{"action": "install"})
	if err != nil || res["installed"] != true {
		t.Fatalf("install: %v %v", res, err)
	}
	t.Logf("server: %v", res["version"])
	for _, shared := range []string{"valkey", "redis"} {
		if exec.Command("systemctl", "is-active", "--quiet", shared).Run() == nil {
			t.Errorf("the shared %s service runs", shared)
		}
	}
	cli = strings.Replace(redisServer(), "-server", "-cli", 1)
	if _, err := redisAccount(map[string]any{"action": "enable", "username": username, "memoryMb": 8}); err == nil {
		t.Error("a limit under the minimum was accepted")
	}
	res, err = redisAccount(map[string]any{"action": "enable", "username": username, "memoryMb": 32})
	if err != nil || res["enabled"] != true || res["active"] != true || res["memoryMb"] != 32 {
		t.Fatalf("enable: %v %v", res, err)
	}
	// The names of the accounts with Redis are not for other users to list.
	if info, err := os.Stat(redisRunDir); err != nil || info.Mode().Perm() != 0711 {
		t.Errorf("%s: %v %v", redisRunDir, info, err)
	}
	if out, err := exec.Command("runuser", "-u", "nobody", "--", "ls", redisRunDir).CombinedOutput(); err == nil {
		t.Errorf("another user listed the folder: %s", out)
	}
	if raw, _ := os.ReadFile("/etc/tmpfiles.d/otono-redis.conf"); !strings.Contains(string(raw), "d /run/otono-redis 0711 root root") {
		t.Errorf("tmpfiles.d: %q", raw)
	}
	if out, err := as(username, "set", "zz", "1"); err != nil || out != "OK" {
		t.Fatalf("the account cannot use its Redis: %s %v", out, err)
	}
	if out, _ := as(username, "config", "get", "maxmemory"); !strings.Contains(out, "33554432") {
		t.Errorf("maxmemory: %s", out)
	}
	if out, _ := as(username, "config", "get", "save"); strings.TrimSpace(strings.TrimPrefix(out, "save")) != "" {
		t.Errorf("save: %q", out)
	}
	// A hostile account cannot open a network port or load code through its own Redis.
	_, _ = as(username, "config", "set", "port", "6391")
	if out, _ := exec.Command("ss", "-Hltn", "sport", "=", ":6391").Output(); len(strings.TrimSpace(string(out))) > 0 {
		t.Errorf("the account opened a port: %s", out)
	}
	if out, _ := as(username, "config", "set", "dir", "/tmp"); out == "OK" {
		t.Error("CONFIG SET dir was accepted")
	}
	if out, _ := as(username, "module", "list"); out == "" {
		t.Log("module list is empty")
	}
	if out, _ := as(username, "module", "load", "/nonexistent.so"); !strings.Contains(out, "not allowed") && !strings.Contains(strings.ToLower(out), "err") {
		t.Errorf("MODULE LOAD: %q", out)
	} else {
		t.Logf("MODULE LOAD: %s", out)
	}
	// Another account's user must not get in: nobody stands in for it.
	if out, err := as("nobody", "get", "zz"); err == nil && out == "1" {
		t.Errorf("another user read the account's Redis")
	}
	if !strings.Contains(strings.Join(watchdogServices(), " "), redisUnit(username)) {
		t.Error("the watchdog does not watch the unit")
	}
	// A new limit: a running server gets it, the stopped one of a suspended account stays stopped.
	if _, err := redisServerOp(map[string]any{"action": "limit", "username": username, "memoryMb": 8}); err == nil {
		t.Error("a limit under the minimum was accepted")
	}
	res, err = redisServerOp(map[string]any{"action": "limit", "username": username, "memoryMb": 40})
	if err != nil || res["memory"].(map[string]int)[username] != 40 {
		t.Fatalf("limit: %v %v", res, err)
	}
	if err := redisWait(username); err != nil {
		t.Fatal(err)
	}
	if out, _ := as(username, "config", "get", "maxmemory"); !strings.Contains(out, "41943040") {
		t.Errorf("maxmemory after the new limit: %s", out)
	}
	_ = exec.Command("systemctl", "disable", "--now", redisUnit(username)).Run()
	if _, err := redisServerOp(map[string]any{"action": "limit", "username": username, "memoryMb": 32}); err != nil {
		t.Error(err)
	}
	if exec.Command("systemctl", "is-active", "--quiet", redisUnit(username)).Run() == nil || redisUnitMemory(username) != 32 {
		t.Error("a new limit started a stopped server, or was not written")
	}
	if out, err := exec.Command("systemctl", "enable", "--now", redisUnit(username)).CombinedOutput(); err != nil {
		t.Fatalf("%s", out)
	}
	if err := redisWait(username); err != nil {
		t.Fatal(err)
	}
	if res, err = redisAccount(map[string]any{"action": "flush", "username": username}); err != nil || res["active"] != true {
		t.Fatalf("flush: %v %v", res, err)
	}
	if out, _ := as(username, "get", "zz"); out != "" {
		t.Errorf("the key survived the flush: %q", out)
	}
}

// TestRedisPHPLive installs PHP's redis extension for every runtime without it. Runs only
// with OTONO_REDIS_PHP_LIVE=1: it installs packages and restarts PHP.
func TestRedisPHPLive(t *testing.T) {
	t.Logf("without: %v", redisPHPWithout())
	if os.Getenv("OTONO_REDIS_PHP_LIVE") != "1" {
		t.Skip("OTONO_REDIS_PHP_LIVE is not set")
	}
	res, err := redisPHP(nil)
	t.Logf("%v %v", res, err)
	if left := redisPHPWithout(); err != nil || len(left) > 0 {
		t.Errorf("still without: %v", left)
	}
}

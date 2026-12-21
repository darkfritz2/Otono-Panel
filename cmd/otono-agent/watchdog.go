package main

// Service watchdog: every minute the agent restarts a hosting service
// that crashed. Only enabled services are watched. A service stopped on purpose (systemctl
// stop, a web-stack switch) ends "inactive" with result "success" and is left alone; a
// crash, an OOM kill or a failed start ends "failed" (or inactive with another result).
// Restarts back off 1, 2, 4, 8, 16 and 32 minutes; after 6 the watchdog gives up until the
// service has run for 10 minutes or is restarted by hand. Services listed in
// /etc/otono/watchdog-ignore (one per line) are not watched. otonod and otono-agent have
// Restart=always in their units instead.

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
)

var watchedServices = []string{"httpd", "nginx", "php-fpm", "mariadb", "postgresql", "named", "postfix", "dovecot", "pure-ftpd", "sshd", msUnit, olsUnit, "opendkim", "spamassassin", "clamd@scan"}

// watchdogServices is the fixed list plus every account's PHP-FPM master (fpm_account.go)
// and Redis:
// a master that keeps crashing hits its unit's start limit and stays down, so its account's
// PHP sites answer 503 until someone restarts it. A master removed on purpose is disabled
// first, so it is skipped like any disabled service.
func watchdogServices() []string {
	out := append([]string{}, watchedServices...)
	for _, m := range accountFPMMasters() {
		out = append(out, strings.TrimSuffix(m.unit(), ".service"))
	}
	// And every account's Redis (redis_account.go): the same start limit applies.
	return append(out, redisUnits()...)
}

const watchdogIgnoreFile = "/etc/otono/watchdog-ignore"

const watchdogMaxAttempts = 6

type wdState struct {
	Attempts    int       `json:"attempts"`
	NextTry     time.Time `json:"nextTry"`
	LastRestart time.Time `json:"lastRestart"`
	LastError   string    `json:"lastError"`
}

var wd = struct {
	sync.Mutex
	m map[string]*wdState
}{m: map[string]*wdState{}}

// watchdogDecide maps systemd's ActiveState and Result to what the watchdog does.
func watchdogDecide(active, result string) string {
	switch active {
	case "active", "activating", "reloading", "deactivating", "refreshing":
		return "healthy"
	case "inactive":
		if result == "success" || result == "" {
			return "stopped" // stopped on purpose
		}
		return "restart"
	case "failed":
		return "restart"
	}
	return "healthy" // unknown state: do nothing
}

func watchdogIgnored() map[string]bool {
	out := map[string]bool{}
	raw, _ := os.ReadFile(watchdogIgnoreFile)
	for _, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out[line] = true
		}
	}
	return out
}

func serviceState(service string) (enabled bool, active, result string) {
	if exec.Command("systemctl", "is-enabled", "--quiet", service).Run() != nil {
		return false, "", ""
	}
	out, err := exec.Command("systemctl", "show", "-p", "ActiveState", "-p", "Result", service).Output()
	if err != nil {
		return true, "", ""
	}
	active, result = parseServiceShow(string(out))
	return true, active, result
}

// parseServiceShow reads "Key=Value" lines; systemd prints properties in its own order, not
// the order asked (Result comes before ActiveState), so --value cannot be used.
func parseServiceShow(out string) (active, result string) {
	for _, line := range strings.Split(out, "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch key {
		case "ActiveState":
			active = value
		case "Result":
			result = value
		}
	}
	return active, result
}

func watchdogLoop() {
	time.Sleep(2 * time.Minute) // leave boot-time starts to systemd
	for {
		watchdogTick(time.Now())
		time.Sleep(time.Minute)
	}
}

func watchdogTick(now time.Time) {
	ignored := watchdogIgnored()
	for _, service := range watchdogServices() {
		if ignored[service] || service == "mariadb" && mariadbUpgrading() {
			continue
		}
		enabled, active, result := serviceState(service)
		if !enabled {
			continue
		}
		wd.Lock()
		s := wd.m[service]
		if s == nil {
			s = &wdState{}
			wd.m[service] = s
		}
		decision := watchdogDecide(active, result)
		if decision == "healthy" && s.Attempts > 0 && now.Sub(s.LastRestart) > 10*time.Minute {
			*s = wdState{LastRestart: s.LastRestart}
		}
		if decision != "restart" || now.Before(s.NextTry) || s.Attempts >= watchdogMaxAttempts {
			wd.Unlock()
			continue
		}
		s.Attempts++
		s.LastRestart = now
		s.NextTry = now.Add(time.Duration(1<<(s.Attempts-1)) * time.Minute)
		attempt := s.Attempts
		wd.Unlock()

		_, _ = runFor(30*time.Second, "systemctl", "reset-failed", service)
		out, err := runFor(90*time.Second, "systemctl", "restart", service)
		msg := ""
		if err != nil {
			msg = lastLines(out, 2)
			if msg == "" {
				msg = err.Error()
			}
		}
		wd.Lock()
		s.LastError = msg
		wd.Unlock()
		log.Printf("watchdog: %s was %s (%s), restart %d/%d: %s", service, active, result, attempt, watchdogMaxAttempts, map[bool]string{true: "ok", false: "failed: " + msg}[err == nil])
	}
}

// watchdogOp: {"action":"status"} lists the watched services; {"action":"set",
// "service":"httpd","monitor":false} adds it to or removes it from the ignore file.
func watchdogOp(payload map[string]any) (map[string]any, error) {
	if str(payload, "action") == "set" {
		service := str(payload, "service")
		known := false
		for _, name := range watchdogServices() {
			known = known || name == service
		}
		if !known {
			return nil, fmt.Errorf("unknown service")
		}
		monitor, _ := payload["monitor"].(bool)
		ignored := watchdogIgnored()
		if monitor {
			delete(ignored, service)
		} else {
			ignored[service] = true
		}
		names := make([]string, 0, len(ignored))
		for name := range ignored {
			names = append(names, name)
		}
		sort.Strings(names)
		text := "# Services the Otono watchdog does not restart, one per line.\n" + strings.Join(names, "\n") + "\n"
		if err := writeFileAtomic(watchdogIgnoreFile, []byte(text), 0644); err != nil {
			return nil, err
		}
		if monitor { // a fresh start for a service that is watched again
			wd.Lock()
			delete(wd.m, service)
			wd.Unlock()
		}
	}
	ignored := watchdogIgnored()
	items := []map[string]any{}
	for _, service := range watchdogServices() {
		enabled, active, result := serviceState(service)
		if !enabled {
			continue
		}
		item := map[string]any{"service": service, "monitored": !ignored[service], "state": active, "result": result}
		wd.Lock()
		if s := wd.m[service]; s != nil {
			item["attempts"], item["lastRestart"], item["lastError"] = s.Attempts, s.LastRestart, s.LastError
			item["gaveUp"] = s.Attempts >= watchdogMaxAttempts
		}
		wd.Unlock()
		items = append(items, item)
	}
	return map[string]any{"items": items}, nil
}

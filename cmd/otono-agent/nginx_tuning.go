package main

// Server-wide NGINX settings (NGINX + Apache stack) and page cache clearing.
//
// The http-level values live in /etc/nginx/conf.d/00-otono-tuning.conf (generated);
// worker_connections and keepalive_timeout are already set by the stock nginx.conf, so
// those two lines are edited there in place. Every change passes nginx -t or is undone.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	nginxConf       = "/etc/nginx/nginx.conf"
	nginxTuningConf = "/etc/nginx/conf.d/00-otono-tuning.conf"
	nginxCacheRoot  = "/var/cache/nginx/otono"
)

// nginxSetting is one editable NGINX value with its limits and default.
type nginxSetting struct {
	key        string
	min, max   int
	def        int
	inNginxCfg bool   // edited in nginx.conf instead of the tuning file
	unit       string // appended in the config ("m", "s" or "")
}

// nginxMaxBody: NGINX's own 1 MB would refuse a WordPress theme, a mail attachment or a database import with a
// 413. Apache's limit is 1 GB, and PHP's own limits decide below that.
const nginxMaxBody = 1024

// nginxFirstTuning gives a server without saved NGINX settings that limit.
func nginxFirstTuning() (created bool, err error) {
	if fileExists(nginxTuningConf) || nginxValueRE("client_max_body_size").Match(mustRead(nginxConf)) {
		return false, nil
	}
	return true, writeFileSynced(nginxTuningConf, fmt.Appendf(nil, "# Otono Panel NGINX settings (generated; edits are overwritten)\nclient_max_body_size %dm;\n", nginxMaxBody), 0644)
}

var nginxSettings = []nginxSetting{
	{key: "worker_connections", min: 256, max: 65535, def: 1024, inNginxCfg: true},
	{key: "keepalive_timeout", min: 0, max: 600, def: 65, inNginxCfg: true},
	{key: "client_max_body_size", min: 1, max: 10240, def: nginxMaxBody, unit: "m"},
	{key: "proxy_read_timeout", min: 5, max: 3600, def: 60, unit: "s"},
	{key: "proxy_send_timeout", min: 5, max: 3600, def: 60, unit: "s"},
	{key: "client_body_timeout", min: 5, max: 3600, def: 60, unit: "s"},
}

var nginxValueRE = func(key string) *regexp.Regexp {
	return regexp.MustCompile(`(?m)^(\s*` + key + `\s+)(\d+)([ms]?)\s*;`)
}

// nginxSettingsOp: {action: "get"} or {action: "set", values: {key: number}, serverTokens: bool}.
func nginxSettingsOp(payload map[string]any) (map[string]any, error) {
	if !nginxFront() {
		return nil, errors.New("NGINX settings need the NGINX + Apache web stack")
	}
	if str(payload, "action") == "set" {
		values, _ := payload["values"].(map[string]any)
		tokens, _ := payload["serverTokens"].(bool)
		if err := nginxApplySettings(values, tokens); err != nil {
			return nil, err
		}
	}
	return nginxReadSettings(), nil
}

// nginxReadSettings returns the current values, falling back to the defaults, and the limits.
func nginxReadSettings() map[string]any {
	conf, _ := os.ReadFile(nginxConf)
	tuning, _ := os.ReadFile(nginxTuningConf)
	values := map[string]any{}
	for _, s := range nginxSettings {
		source := tuning
		if s.inNginxCfg {
			source = conf
		}
		values[s.key] = s.def
		if m := nginxValueRE(s.key).FindSubmatch(source); m != nil {
			if n, err := strconv.Atoi(string(m[2])); err == nil {
				values[s.key] = n
			}
		}
	}
	limits := map[string]any{}
	for _, s := range nginxSettings {
		limits[s.key] = []int{s.min, s.max}
	}
	return map[string]any{"values": values, "limits": limits, "serverTokens": !strings.Contains(string(tuning), "server_tokens off;")}
}

// nginxApplySettings writes the settings, tests the config and reloads nginx. On any
// failure both files are put back.
func nginxApplySettings(values map[string]any, serverTokens bool) error {
	oldConf, err := os.ReadFile(nginxConf)
	if err != nil {
		return err
	}
	oldTuning, tuningErr := os.ReadFile(nginxTuningConf)
	conf := string(oldConf)
	tuning := "# Otono Panel NGINX settings (generated; edits are overwritten)\n"
	for _, s := range nginxSettings {
		raw, ok := values[s.key]
		if !ok {
			continue
		}
		f, isNum := raw.(float64)
		n := int(f)
		if !isNum || float64(n) != f || n < s.min || n > s.max {
			return fmt.Errorf("%s must be a whole number from %d to %d", s.key, s.min, s.max)
		}
		if s.inNginxCfg {
			re := nginxValueRE(s.key)
			if !re.MatchString(conf) {
				return fmt.Errorf("nginx.conf has no %s line to change", s.key)
			}
			conf = re.ReplaceAllString(conf, "${1}"+strconv.Itoa(n)+";")
			continue
		}
		tuning += fmt.Sprintf("%s %d%s;\n", s.key, n, s.unit)
	}
	if serverTokens {
		tuning += "server_tokens on;\n"
	} else {
		tuning += "server_tokens off;\n"
	}
	undo := func() {
		_ = writeKeepingOwner(nginxConf, oldConf)
		if tuningErr == nil {
			_ = writeOwnedBy(nginxTuningConf, oldTuning, 0644, "root")
		} else {
			_ = os.Remove(nginxTuningConf)
		}
	}
	if err := writeKeepingOwner(nginxConf, []byte(conf)); err != nil {
		return err
	}
	if err := writeOwnedBy(nginxTuningConf, []byte(tuning), 0644, "root"); err != nil {
		undo()
		return err
	}
	if out, err := runFor(time.Minute, "nginx", "-t"); err != nil {
		undo()
		return fmt.Errorf("nginx test: %s", lastLines(out, 2))
	}
	if err := reloadNginx(); err != nil {
		undo()
		_ = reloadNginx()
		return fmt.Errorf("nginx reload: %w", err)
	}
	return nil
}

// nginxCachePurge: {domains: [...]} clears those sites' page cache; {all: true} every site's.
func nginxCachePurge(payload map[string]any) (map[string]any, error) {
	var dirs []string
	if all, _ := payload["all"].(bool); all {
		dirs, _ = filepath.Glob(filepath.Join(nginxCacheRoot, "*"))
	} else {
		for _, raw := range anySlice(payload["domains"]) {
			domain := strings.ToLower(fmt.Sprint(raw))
			if !domainRE.MatchString(domain) {
				return nil, fmt.Errorf("invalid domain %q", domain)
			}
			dirs = append(dirs, filepath.Join(nginxCacheRoot, strings.ReplaceAll(domain, ".", "_")))
		}
	}
	cleared := 0
	for _, dir := range dirs {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			continue
		} // a symlink is never followed
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			_ = os.RemoveAll(filepath.Join(dir, e.Name()))
		}
		cleared++
	}
	return map[string]any{"cleared": cleared}, nil
}

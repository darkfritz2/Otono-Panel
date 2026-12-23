package main

// Web Disk: WebDAV access to account files at https://<site>/.webdisk/.
//
// Each account with Web Disk logins gets a socket-activated service that runs as the
// account's own user (never root): systemd holds 127.0.0.1:<port>, nginx proxies
// /.webdisk/ of the account's sites to it. The service checks the login itself, because
// every local user can reach a loopback port directly.

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/net/webdav"
)

const (
	webdiskDir       = "/etc/otono-webdisk" // not under /etc/otono (0750): the services read it
	webdiskPortMin   = 29000
	webdiskPortMax   = 29999
	webdiskPrefix    = "/.webdisk"
	webdiskMaxLogins = 20
	// Root-only nginx includes holding each account's proxy key (not under conf.d).
	webdiskIncludeDir = "/etc/nginx/otono-webdisk"
)

var webdiskLoginRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// webdiskLogin is one Web Disk login: a bcrypt hash, a folder inside the home and a read-only flag.
type webdiskLogin struct {
	Login    string `json:"login"`
	Hash     string `json:"hash"`
	Dir      string `json:"dir"`
	ReadOnly bool   `json:"readOnly"`
}

// webdiskConfig is the account's file under /etc/otono-webdisk, read by its service.
type webdiskConfig struct {
	Port   int            `json:"port"`
	Key    string         `json:"key"` // nginx sends it; other local users cannot read it
	Logins []webdiskLogin `json:"logins"`
}

// webdiskInclude is the nginx include that carries the account's proxy key.
func webdiskInclude(username string) string { return filepath.Join(webdiskIncludeDir, username+".inc") }

// readWebdiskConfig loads the account's Web Disk config.
func readWebdiskConfig(username string) (webdiskConfig, error) {
	var config webdiskConfig
	raw, err := os.ReadFile(webdiskConfigPath(username))
	if err != nil {
		return config, err
	}
	return config, json.Unmarshal(raw, &config)
}

func webdiskUnit(username string) string       { return "otono-webdisk-" + username }
func webdiskConfigPath(username string) string { return filepath.Join(webdiskDir, username+".json") }

// validWebdiskDir accepts "" (the home) or a clean relative path inside it.
func validWebdiskDir(dir string) bool {
	if dir == "" {
		return true
	}
	if len(dir) > 255 || strings.HasPrefix(dir, "/") || strings.ContainsAny(dir, "\x00\r\n\\") {
		return false
	}
	clean := filepath.Clean(dir)
	return clean == dir && clean != "." && clean != ".." && !strings.HasPrefix(clean, "../")
}

// webdiskSync writes the account's logins and starts (or, with none, removes) its service.
func webdiskSync(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	if err := panelUserHome(username, str(payload, "homeDir")); err != nil {
		return nil, err
	}
	account, uid, err := panelUser(username)
	if err != nil {
		return nil, err
	}
	gid, _ := strconv.Atoi(account.Gid)
	config := webdiskConfig{Port: intValue(payload, "port", 0)}
	for _, raw := range anySlice(payload["logins"]) {
		item, _ := raw.(map[string]any)
		login := webdiskLogin{Login: str(item, "login"), Hash: str(item, "hash"), Dir: str(item, "dir"), ReadOnly: boolValue(item, "readOnly")}
		if !webdiskLoginRE.MatchString(login.Login) {
			return nil, fmt.Errorf("invalid Web Disk login %q", login.Login)
		}
		if !strings.HasPrefix(login.Hash, "$2") || len(login.Hash) > 100 {
			return nil, errors.New("invalid password hash")
		}
		if !validWebdiskDir(login.Dir) {
			return nil, fmt.Errorf("invalid directory %q", login.Dir)
		}
		config.Logins = append(config.Logins, login)
	}
	if len(config.Logins) == 0 {
		return map[string]any{"enabled": false}, removeWebdisk(username)
	}
	if !nginxFront() {
		return nil, errors.New("Web Disk needs the NGINX + Apache web stack")
	}
	if len(config.Logins) > webdiskMaxLogins {
		return nil, fmt.Errorf("at most %d Web Disk logins", webdiskMaxLogins)
	}
	if config.Port < webdiskPortMin || config.Port > webdiskPortMax {
		return nil, errors.New("invalid Web Disk port")
	}

	if previous, err := readWebdiskConfig(username); err == nil && len(previous.Key) == 64 {
		config.Key = previous.Key
	}
	if config.Key == "" {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return nil, err
		}
		config.Key = hex.EncodeToString(buf)
	}
	if err := os.MkdirAll(webdiskDir, 0755); err != nil {
		return nil, err
	}
	if err := os.Chmod(webdiskDir, 0755); err != nil {
		return nil, err
	} // umask 077
	if err := os.MkdirAll(webdiskIncludeDir, 0700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(webdiskInclude(username), []byte("proxy_set_header X-Otono-Webdisk-Key \""+config.Key+"\";\n"), 0600); err != nil {
		return nil, err
	}
	// nginx (httpd_t) may connect to loopback ports only with this boolean.
	if out, err := runFor(10*time.Second, "getsebool", "httpd_can_network_connect"); err == nil && strings.Contains(out, "off") {
		_, _ = runFor(120*time.Second, "setsebool", "-P", "httpd_can_network_connect", "1")
	}
	raw, _ := json.MarshalIndent(config, "", "  ")
	// Readable by the service (the account's group), never by other users.
	temp := webdiskConfigPath(username) + ".tmp"
	if err := os.WriteFile(temp, raw, 0640); err != nil {
		return nil, err
	}
	if err := os.Chown(temp, 0, gid); err != nil {
		return nil, err
	}
	if err := os.Chmod(temp, 0640); err != nil {
		return nil, err
	} // the agent's umask strips group read
	if err := renameSynced(temp, webdiskConfigPath(username)); err != nil {
		return nil, err
	}

	unit := webdiskUnit(username)
	socket := fmt.Sprintf("[Unit]\nDescription=Otono Panel Web Disk socket for %s\n\n[Socket]\nListenStream=127.0.0.1:%d\nNoDelay=true\n\n[Install]\nWantedBy=sockets.target\n", username, config.Port)
	service := fmt.Sprintf("[Unit]\nDescription=Otono Panel Web Disk for %s\nRequires=%s.socket\n\n[Service]\nUser=%s\nGroup=%s\nExecStart=/usr/local/bin/otono-agent webdisk-serve %s\nSlice=user-%d.slice\nNoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=full\nUMask=0022\n",
		username, unit, username, username, username, uid)
	_, activeErr := runFor(10*time.Second, "systemctl", "is-active", "--quiet", unit+".socket")
	wasActive := activeErr == nil
	if raw, err := os.ReadFile("/etc/systemd/system/" + unit + ".socket"); err == nil && string(raw) != socket && wasActive {
		// A new port: nginx must stop using the old one before it is released.
		if err := stopWebdisk(username); err != nil {
			return nil, err
		}
		wasActive = false
	}
	writeIfChanged("/etc/systemd/system/"+unit+".socket", socket)
	writeIfChanged("/etc/systemd/system/"+unit+".service", service)
	_, _ = runFor(30*time.Second, "systemctl", "daemon-reload")
	if !accountActive(username) {
		return map[string]any{"enabled": true, "port": config.Port, "started": false}, nil
	}
	if out, err := runFor(30*time.Second, "systemctl", "enable", "--now", unit+".socket"); err != nil {
		return nil, fmt.Errorf("Web Disk socket on port %d (in use by another process?): %s", config.Port, lastLines(out, 2))
	}
	// newlyStarted: the sites need site.apply to get their /.webdisk/ location.
	return map[string]any{"enabled": true, "port": config.Port, "started": true, "newlyStarted": !wasActive}, nil
}

// accountActive is false while the account is suspended (its home is locked).
func accountActive(username string) bool {
	account, err := user.Lookup(username)
	if err != nil {
		return false
	}
	info, err := os.Stat(account.HomeDir)
	return err == nil && info.Mode().Perm() != 0
}

// writeIfChanged writes content to path unless it is already there; it reports whether it wrote.
func writeIfChanged(path, content string) bool {
	if raw, err := os.ReadFile(path); err == nil && string(raw) == content {
		return false
	}
	_ = os.WriteFile(path, []byte(content), 0644)
	return true
}

// stripWebdiskNginx removes the account's /.webdisk/ locations from the site configs and
// reloads nginx. It runs before the port is released: another local user could bind the
// free port and nginx would hand them the account's Web Disk passwords.
func stripWebdiskNginx(username string) error {
	if !nginxFront() {
		return nil
	} // only NGINX serves /.webdisk/
	needle := "include " + webdiskInclude(username) + ";"
	const head, tail = "    location ^~ " + webdiskPrefix + "/ {\n", "\n    }\n"
	confs, _ := filepath.Glob("/etc/nginx/conf.d/otono-*.conf")
	changed := false
	for _, path := range confs {
		raw, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(raw), needle) {
			continue
		}
		text := string(raw)
		for at := strings.Index(text, needle); at >= 0; at = strings.Index(text, needle) {
			start := strings.LastIndex(text[:at], head)
			end := strings.Index(text[at:], tail)
			if start < 0 || end < 0 {
				return fmt.Errorf("%s: unexpected Web Disk block", path)
			}
			text = text[:start] + text[at+end+len(tail):]
		}
		if err := os.WriteFile(path, []byte(text), 0644); err != nil {
			return err
		}
		changed = true
	}
	if !changed {
		return nil
	}
	if out, err := exec.Command("nginx", "-t").CombinedOutput(); err != nil {
		return fmt.Errorf("nginx -t: %s", lastLines(string(out), 2))
	}
	return reloadNginx()
}

// stopWebdisk takes the location off the sites, then stops the service and its socket
// (suspend, move). If nginx cannot be updated the socket stays bound: the service itself
// refuses while the home is locked.
func stopWebdisk(username string) error {
	if _, err := os.Stat(webdiskConfigPath(username)); err != nil {
		return nil
	}
	if err := stripWebdiskNginx(username); err != nil {
		return fmt.Errorf("Web Disk: %w", err)
	}
	unit := webdiskUnit(username)
	_, _ = runFor(30*time.Second, "systemctl", "stop", unit+".socket", unit+".service")
	return nil
}

// startWebdisk starts the socket again if the account has Web Disk logins. The sites get
// their location from the next site.apply, which only adds it while the socket is up.
func startWebdisk(username string) error {
	if _, err := os.Stat(webdiskConfigPath(username)); err != nil {
		return nil
	}
	if out, err := runFor(30*time.Second, "systemctl", "start", webdiskUnit(username)+".socket"); err != nil {
		return fmt.Errorf("Web Disk socket: %s", lastLines(out, 2))
	}
	return nil
}

// removeWebdisk stops the account's Web Disk service and deletes its units, config and nginx include.
func removeWebdisk(username string) error {
	unit := webdiskUnit(username)
	if err := stripWebdiskNginx(username); err != nil {
		return fmt.Errorf("Web Disk: %w", err)
	}
	_, _ = runFor(30*time.Second, "systemctl", "disable", "--now", unit+".socket")
	_, _ = runFor(30*time.Second, "systemctl", "stop", unit+".service")
	for _, path := range []string{"/etc/systemd/system/" + unit + ".socket", "/etc/systemd/system/" + unit + ".service", webdiskConfigPath(username), webdiskInclude(username)} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	_, _ = runFor(30*time.Second, "systemctl", "daemon-reload")
	return nil
}

// webdiskLocation is the nginx block a site of username gets while its socket is up.
func webdiskLocation(username string) string {
	config, err := readWebdiskConfig(username)
	if err != nil || config.Port < webdiskPortMin || config.Port > webdiskPortMax {
		return ""
	}
	if _, err := os.Stat(webdiskInclude(username)); err != nil {
		return ""
	}
	if _, err := runFor(10*time.Second, "systemctl", "is-active", "--quiet", webdiskUnit(username)+".socket"); err != nil {
		return ""
	}
	return fmt.Sprintf("    location ^~ %s/ {\n        proxy_pass http://127.0.0.1:%d;\n        include %s;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        client_max_body_size 0;\n        proxy_request_buffering off;\n        proxy_buffering off;\n        proxy_read_timeout 600s;\n        proxy_send_timeout 600s;\n    }\n", webdiskPrefix, config.Port, webdiskInclude(username))
}

// withWebdisk adds the Web Disk location before the dotfile deny rule of a site config.
func withWebdisk(config, username string) string {
	location := webdiskLocation(username)
	marker := "    location ~ /\\.(?!well-known)"
	if location == "" || !strings.Contains(config, marker) {
		return config
	}
	return strings.Replace(config, marker, location+marker, 1)
}

// ---- the service (runs as the account user) ----

// webdiskServer is the state of one running Web Disk service.
type webdiskServer struct {
	username string
	home     string
	mu       sync.Mutex
	modTime  time.Time
	config   webdiskConfig
	handlers map[string]*webdav.Handler
	authOK   map[[32]byte]time.Time // login+password digests verified recently
	failures map[string][]time.Time // per client IP
}

// webdiskServe is the service itself (otono-agent webdisk-serve <user>): a WebDAV server
// on the socket systemd passes in.
func webdiskServe(username string) {
	current, err := user.Current()
	if err != nil || current.Username != username || current.Uid == "0" {
		fmt.Fprintln(os.Stderr, "webdisk-serve must run as the account user")
		os.Exit(2)
	}
	if os.Getenv("LISTEN_FDS") != "1" || os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		fmt.Fprintln(os.Stderr, "webdisk-serve expects one socket from systemd")
		os.Exit(2)
	}
	listener, err := net.FileListener(os.NewFile(3, "webdisk"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	server := &webdiskServer{username: username, home: current.HomeDir, handlers: map[string]*webdav.Handler{}, authOK: map[[32]byte]time.Time{}, failures: map[string][]time.Time{}}
	httpServer := &http.Server{Handler: server, ReadHeaderTimeout: 30 * time.Second, IdleTimeout: 2 * time.Minute}
	if err := httpServer.Serve(listener); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// load re-reads the config when the panel changed it.
func (s *webdiskServer) load() {
	info, err := os.Stat(webdiskConfigPath(s.username))
	if err != nil || info.ModTime().Equal(s.modTime) {
		return
	}
	raw, err := os.ReadFile(webdiskConfigPath(s.username))
	if err != nil {
		return
	}
	var config webdiskConfig
	if json.Unmarshal(raw, &config) != nil {
		return
	}
	s.config, s.modTime = config, info.ModTime()
	s.handlers = map[string]*webdav.Handler{}
	s.authOK = map[[32]byte]time.Time{}
}

// ServeHTTP checks the proxy key, HTTPS, the account state and the login, then serves
// WebDAV from the login's folder.
func (s *webdiskServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.load()
	key := s.config.Key
	s.mu.Unlock()
	// Only nginx knows the key, so the headers below are trustworthy once it matches.
	if key == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Otono-Webdisk-Key")), []byte(key)) != 1 {
		http.Error(w, "Use https://<your site>/.webdisk/", http.StatusForbidden)
		return
	}
	if r.Header.Get("X-Forwarded-Proto") != "https" {
		http.Error(w, "Web Disk requires HTTPS", http.StatusForbidden)
		return
	}
	// Suspended (mode 0000) or being moved (owned by root): no access.
	if info, err := os.Stat(s.home); err != nil || info.Mode().Perm()&0700 == 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		http.Error(w, "This account is not available", http.StatusServiceUnavailable)
		return
	}
	ip := r.Header.Get("X-Real-IP")
	s.mu.Lock()
	recent := []time.Time{}
	for _, at := range s.failures[ip] {
		if time.Since(at) < 15*time.Minute {
			recent = append(recent, at)
		}
	}
	if len(recent) == 0 {
		delete(s.failures, ip)
	} else {
		s.failures[ip] = recent
	}
	if len(recent) >= 10 {
		s.mu.Unlock()
		http.Error(w, "Too many failed logins; try again later", http.StatusTooManyRequests)
		return
	}
	name, password, ok := r.BasicAuth()
	var entry *webdiskLogin
	for i := range s.config.Logins {
		if s.config.Logins[i].Login == name {
			login := s.config.Logins[i]
			entry = &login
		}
	}
	digest := sha256.Sum256([]byte(name + "\x00" + password))
	cached := entry != nil && time.Since(s.authOK[digest]) < 5*time.Minute
	s.mu.Unlock()
	if !ok || entry == nil || (!cached && bcrypt.CompareHashAndPassword([]byte(entry.Hash), []byte(password)) != nil) {
		if ok {
			s.mu.Lock()
			if len(s.failures) > 10000 {
				s.failures = map[string][]time.Time{}
			} // bounded memory
			s.failures[ip] = append(s.failures[ip], time.Now())
			s.mu.Unlock()
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="Web Disk", charset="UTF-8"`)
		http.Error(w, "Login required", http.StatusUnauthorized)
		return
	}
	if entry.ReadOnly {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions, "PROPFIND":
		default:
			http.Error(w, "This Web Disk login is read-only", http.StatusForbidden)
			return
		}
	}
	root := filepath.Join(s.home, entry.Dir)
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		http.Error(w, "The Web Disk folder does not exist", http.StatusNotFound)
		return
	}
	s.mu.Lock()
	s.authOK[digest] = time.Now()
	handler := s.handlers[entry.Login]
	if handler == nil {
		handler = &webdav.Handler{Prefix: webdiskPrefix, FileSystem: webdav.Dir(root), LockSystem: webdav.NewMemLS()}
		s.handlers[entry.Login] = handler
	}
	s.mu.Unlock()
	handler.ServeHTTP(w, r)
}

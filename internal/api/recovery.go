package api

// Recovery mode: the panel while MariaDB does not answer (docs/RECOVERY.md).
//
// otonod keeps its ports open without the database. The administrator port then serves a
// small console: sign in with a copy of the administrators' password hashes and 2FA
// secrets (WriteRecoveryAdmins, refreshed every minute while the database is up), see why
// MariaDB is down (status, its log, disk and memory) and start or restart it. The account
// port serves a maintenance page: sites, mail, FTP and DNS do not use the panel's database
// and keep working. Every other API call answers 503 "maintenance". When the database
// answers again the normal panel returns by itself; queued jobs run on.
//
// Sign-in is not weaker than the normal one: the same Argon2id hash, the authenticator
// code when 2FA is on (a code is accepted once; recovery codes are not, as their use could
// not be recorded), the administrator port only, and at most 5 failures per address and
// per user name in 15 minutes. The host access rules are firewall rules and still apply.
// Sessions live in memory and end with recovery mode or after 15 minutes. audit_logs cannot
// be written, so sign-ins and MariaDB actions go to otonod's journal.

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/security"
)

// RecoveryAdminsFile is otonod's own copy of the administrators' sign-in data (mode 0600,
// owner otono): otonod reads the same values from the database whenever it is up. It has a
// folder of its own because the folder above belongs to root (cmd/otono-agent/panel_folder.go).
var RecoveryAdminsFile = "/opt/otono-v3/state/recovery-admins.json" // a var for tests

const (
	recoveryCookie   = "otono_recovery"
	recoveryEndpoint = "unix:///run/otono/agent.sock" // the local agent: the nodes table is out of reach
	recoveryMaxFails = 5
	recoveryWindow   = 15 * time.Minute
)

type recoveryAdmin struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Hash     string `json:"hash"`
	TOTP     string `json:"totp,omitempty"`  // the stored (sealed) secret when 2FA is on
	TwoFA    bool   `json:"twoFA,omitempty"` // 2FA is on: a code is required even if TOTP is empty
	From     string `json:"from,omitempty"`  // the addresses administrators may work from (admin_address.go)
}

// WriteRecoveryAdmins copies the active administrators' sign-in data to RecoveryAdminsFile
// when it changed. A failed read leaves the last good copy.
func WriteRecoveryAdmins(db *sql.DB) error {
	from, err := adminAddressList(db)
	if err != nil {
		return err
	}
	rows, err := db.Query(`SELECT u.id,u.username,u.password_hash,IF(t.enabled=1,COALESCE(t.secret,''),''),COALESCE(t.enabled,0)=1
		FROM users u LEFT JOIN user_totp t ON t.user_id=u.id WHERE u.role='admin' AND u.status='active' ORDER BY u.id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	admins := []recoveryAdmin{}
	for rows.Next() {
		var a recoveryAdmin
		if err := rows.Scan(&a.ID, &a.Username, &a.Hash, &a.TOTP, &a.TwoFA); err != nil {
			return err
		}
		a.From = from
		admins = append(admins, a)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	raw, _ := json.Marshal(admins)
	if old, err := os.ReadFile(RecoveryAdminsFile); err == nil && bytes.Equal(old, raw) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(RecoveryAdminsFile), 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(RecoveryAdminsFile), ".recovery-admins-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil { // a power cut must not leave an empty copy
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), RecoveryAdminsFile)
}

// Recovery serves the panel while the database is down.
type Recovery struct {
	Cfg   config.Config
	Agent agent.Client

	down   atomic.Bool
	reason atomic.Value // string: the last database error

	argon  chan struct{} // at most 2 password checks at a time: memory is tight while MariaDB is down
	lastDB atomic.Int64  // unix time of the last MariaDB start/restart

	mu       sync.Mutex
	sessions map[string]recoverySession // token hash -> session
	fails    map[string][]time.Time     // "ip:<addr>" or "user:<name>" -> failure times
	used     map[string]time.Time       // "<user id>:<code>" -> when an authenticator code was used
}

type recoverySession struct {
	user    string
	expires time.Time
}

func NewRecovery(cfg config.Config) *Recovery {
	return &Recovery{Cfg: cfg, argon: make(chan struct{}, 2), sessions: map[string]recoverySession{}, fails: map[string][]time.Time{}, used: map[string]time.Time{}}
}

// SetDown records the database state: an error turns recovery mode on, nil turns it off
// and ends the recovery sessions.
func (rc *Recovery) SetDown(err error) {
	if err == nil {
		if rc.down.Swap(false) {
			log.Printf("recovery mode off: the database answers again")
		}
		rc.mu.Lock()
		rc.sessions = map[string]recoverySession{}
		rc.mu.Unlock()
		return
	}
	rc.reason.Store(err.Error())
	if !rc.down.Swap(true) {
		log.Printf("recovery mode on: %v", err)
	}
}

// Down reports recovery mode.
func (rc *Recovery) Down() bool { return rc.down.Load() }

// Wrap sends every request to the recovery console while the database is down.
func (rc *Recovery) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rc.Down() {
			rc.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Probe pings the database every 5 seconds over its own single connection, so a panel
// pool held busy by slow requests does not count as an outage (that would let anyone
// with many slow requests switch the panel to recovery mode). Three failures in a row turn
// recovery mode on; one answer turns it off.
func (rc *Recovery) Probe(ctx context.Context, dsn string) {
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		log.Printf("recovery probe: %v", err)
		return
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(10 * time.Minute)
	failed := 0
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := db.PingContext(pctx)
		cancel()
		if err == nil {
			failed = 0
			rc.SetDown(nil)
			continue
		}
		if failed++; failed >= 3 {
			rc.SetDown(err)
		}
	}
}

// onUserPortOf reports whether the request came in on the account panel port.
func onUserPortOf(cfg config.Config, r *http.Request) bool {
	addr, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if addr == nil || cfg.UserAddr == "" {
		return false
	}
	_, port, _ := net.SplitHostPort(addr.String())
	_, want, _ := net.SplitHostPort(cfg.UserAddr)
	return port != "" && port == want
}

func (rc *Recovery) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	userPort := onUserPortOf(rc.Cfg, r)
	path := r.URL.Path
	if !strings.HasPrefix(path, "/api/") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.WriteHeader(http.StatusServiceUnavailable)
		if userPort {
			_, _ = w.Write([]byte(maintenancePage))
		} else {
			_, _ = w.Write([]byte(recoveryPage))
		}
		return
	}
	if path == "/api/health" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "recovery"})
		return
	}
	if userPort || !strings.HasPrefix(path, "/api/recovery/") {
		writeError(w, http.StatusServiceUnavailable, "maintenance", "The control panel is under maintenance; sites and mail keep working.")
		return
	}
	// Every change needs the console's own header and the same origin: a form on another
	// site can send neither (the cookie is SameSite=Strict as well).
	if r.Method != http.MethodGet && (r.Header.Get("X-Otono-Recovery") != "1" || !sameOrigin(r)) {
		writeError(w, http.StatusForbidden, "forbidden", "Cross-origin request refused")
		return
	}
	switch {
	case path == "/api/recovery/login" && r.Method == http.MethodPost:
		rc.login(w, r)
		return
	case path == "/api/recovery/logout" && r.Method == http.MethodPost:
		if c, err := r.Cookie(recoveryCookie); err == nil {
			rc.mu.Lock()
			delete(rc.sessions, security.HashToken(c.Value))
			rc.mu.Unlock()
		}
		http.SetCookie(w, &http.Cookie{Name: recoveryCookie, Value: "", Path: "/api/recovery/", MaxAge: -1, HttpOnly: true,
			SameSite: http.SameSiteStrictMode, Secure: rc.Cfg.CookieSecure})
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	user := rc.sessionUser(r)
	if user == "" {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Sign in")
		return
	}
	switch {
	case path == "/api/recovery/status" && r.Method == http.MethodGet:
		reason, _ := rc.reason.Load().(string)
		status, err := rc.Agent.Call(recoveryEndpoint, "db.status", map[string]any{})
		out := map[string]any{"user": user, "error": reason, "status": status}
		if err != nil {
			out["agentError"] = err.Error()
		}
		writeJSON(w, 200, out)
	case path == "/api/recovery/mariadb" && r.Method == http.MethodPost:
		var body struct {
			Action string `json:"action"`
		}
		if !decode(w, r, &body) {
			return
		}
		if body.Action != "start" && body.Action != "restart" {
			writeError(w, 400, "validation_failed", "action must be start or restart")
			return
		}
		// One action a minute: a second click would restart MariaDB in the middle of its
		// crash recovery. The agent only queues the systemd job (--no-block); the page
		// follows the state.
		now := time.Now().Unix()
		if last := rc.lastDB.Load(); now-last < 60 || !rc.lastDB.CompareAndSwap(last, now) {
			writeError(w, 409, "busy", "MariaDB was started or restarted less than a minute ago; watch its state")
			return
		}
		log.Printf("recovery: %s asked to %s MariaDB from %s", user, body.Action, clientIP(r))
		res, err := rc.Agent.Call(recoveryEndpoint, "db.service", map[string]any{"action": body.Action})
		if err != nil {
			log.Printf("recovery: MariaDB %s failed: %v", body.Action, err)
			writeError(w, 502, "agent_error", err.Error())
			return
		}
		writeJSON(w, 200, res)
	default:
		writeError(w, 404, "not_found", "Not found")
	}
}

// failed reports whether key reached the failure limit; add records one more failure
// (at most recoveryMaxFails are kept). The caller holds rc.mu.
func (rc *Recovery) failed(key string, add bool, now time.Time) bool {
	kept := []time.Time{}
	for _, t := range rc.fails[key] {
		if now.Sub(t) < recoveryWindow {
			kept = append(kept, t)
		}
	}
	if add {
		kept = append(kept, now)
	}
	if len(kept) > recoveryMaxFails {
		kept = kept[len(kept)-recoveryMaxFails:]
	}
	if len(kept) == 0 {
		delete(rc.fails, key)
	} else {
		rc.fails[key] = kept
	}
	return len(kept) >= recoveryMaxFails
}

func (rc *Recovery) login(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !decode(w, r, &body) {
		return
	}
	name := strings.ToLower(strings.TrimSpace(body.Username))
	ip := clientIP(r)
	now := time.Now()
	if len(name) > 64 || len(body.Password) > 1024 || len(body.Code) > 32 {
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid username or password")
		return
	}
	refuse := func(code, msg string) {
		rc.mu.Lock()
		rc.failed("ip:"+ip, true, now)
		rc.failed("user:"+name, true, now)
		rc.mu.Unlock()
		log.Printf("recovery: sign-in refused for %q from %s (%s)", name, ip, code)
		time.Sleep(250 * time.Millisecond)
		writeError(w, http.StatusUnauthorized, code, msg)
	}
	rc.mu.Lock()
	if len(rc.fails) > 10000 {
		for k := range rc.fails { // expired entries go; live ones stay, so no lockout is lost
			rc.failed(k, false, now)
		}
	}
	// Still flooded: refuse every sign-in rather than forget lockouts (fail closed).
	blocked := len(rc.fails) > 10000 || rc.failed("ip:"+ip, false, now) || rc.failed("user:"+name, false, now)
	rc.mu.Unlock()
	if blocked {
		refuse("invalid_credentials", "Invalid username or password")
		return
	}
	var admin recoveryAdmin
	var admins []recoveryAdmin
	if raw, err := os.ReadFile(RecoveryAdminsFile); err == nil {
		_ = json.Unmarshal(raw, &admins)
	}
	for _, a := range admins {
		if strings.EqualFold(a.Username, name) {
			admin = a
		}
	}
	// The hash check always runs, so the answer time does not tell which names exist.
	hash := admin.Hash
	if hash == "" {
		hash = dummyPasswordHash()
	}
	select {
	case rc.argon <- struct{}{}:
	case <-r.Context().Done():
		return
	}
	ok := security.VerifyPassword(body.Password, hash)
	<-rc.argon
	if !ok || admin.Hash == "" || !tokenIPAllowed(ip, admin.From) {
		refuse("invalid_credentials", "Invalid username or password")
		return
	}
	if admin.TOTP != "" || admin.TwoFA {
		code := strings.TrimSpace(body.Code)
		if code == "" {
			writeError(w, http.StatusUnauthorized, "two_factor_required", "Authenticator code required")
			return
		}
		// A secret that is empty or does not open (no key file) refuses: recovery codes are
		// not taken here.
		plain, err := security.OpenTOTP(admin.ID, admin.TOTP)
		key := security.Itoa(admin.ID) + ":" + code
		rc.mu.Lock()
		for k, t := range rc.used {
			if now.Sub(t) > 3*time.Minute {
				delete(rc.used, k)
			}
		}
		_, reused := rc.used[key]
		valid := err == nil && admin.TOTP != "" && !reused && security.ValidateTOTP(plain, code, now)
		if valid {
			rc.used[key] = now // marked under the same lock: two requests cannot both use it
		}
		rc.mu.Unlock()
		if !valid {
			refuse("invalid_code", "Invalid authenticator code")
			return
		}
	}
	token := security.RandomToken(32)
	rc.mu.Lock()
	for k, s := range rc.sessions {
		if now.After(s.expires) {
			delete(rc.sessions, k)
		}
	}
	// 15 minutes: the copy may be older than a demotion or a new password.
	rc.sessions[security.HashToken(token)] = recoverySession{user: admin.Username, expires: now.Add(15 * time.Minute)}
	rc.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: recoveryCookie, Value: token, Path: "/api/recovery/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: rc.Cfg.CookieSecure, MaxAge: 900})
	log.Printf("recovery: %s signed in from %s", admin.Username, ip)
	writeJSON(w, 200, map[string]any{"user": admin.Username})
}

// sessionUser is the signed-in administrator of the request, or "".
func (rc *Recovery) sessionUser(r *http.Request) string {
	c, err := r.Cookie(recoveryCookie)
	if err != nil {
		return ""
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	s, ok := rc.sessions[security.HashToken(c.Value)]
	if !ok || time.Now().After(s.expires) {
		return ""
	}
	return s.user
}

const maintenancePage = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Maintenance</title>
<style>body{font:16px/1.5 system-ui,sans-serif;background:#f4f6f8;color:#1d2733;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}main{background:#fff;border-radius:10px;padding:32px 36px;max-width:460px;box-shadow:0 2px 12px rgba(0,0,0,.08)}h1{font-size:22px;margin:0 0 10px}</style></head>
<body><main><h1>Control panel under maintenance</h1><p>Your sites, mail and FTP keep working. The control panel will be back shortly; this page reloads by itself.</p></main>
<script>setTimeout(()=>location.reload(),30000)</script></body></html>`

const recoveryPage = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Recovery mode</title>
<style>body{font:15px/1.5 system-ui,sans-serif;background:#f4f6f8;color:#1d2733;margin:0;padding:28px}main{max-width:980px;margin:0 auto}.card{background:#fff;border-radius:10px;padding:20px 24px;margin-bottom:16px;box-shadow:0 2px 12px rgba(0,0,0,.06)}h1{font-size:22px;margin:0 0 6px}h2{font-size:16px;margin:0 0 10px}
input{display:block;margin:6px 0 12px;padding:8px;width:260px;border:1px solid #c5ced8;border-radius:6px}button{padding:8px 14px;border-radius:6px;border:1px solid #2f6fdf;background:#2f6fdf;color:#fff;cursor:pointer;margin-right:8px}button.alt{background:#fff;color:#2f6fdf}
pre{background:#0f1720;color:#d6e2ee;padding:12px;border-radius:6px;overflow:auto;max-height:340px;font-size:12px;white-space:pre-wrap}.bad{color:#c0392b;font-weight:600}.ok{color:#1e8449;font-weight:600}.muted{color:#66737f;font-size:13px}#msg{min-height:20px;color:#c0392b}</style></head>
<body><main><div class="card"><h1>Recovery mode: the database does not answer</h1><p class="muted">The panel's database (MariaDB) is down. Sites, mail, FTP and DNS keep working. The normal panel comes back by itself once MariaDB answers.</p></div>
<div class="card" id="login" hidden><h2>Administrator sign-in</h2><form id="f"><label>User name<input name="username" autocomplete="username" required></label><label>Password<input name="password" type="password" autocomplete="current-password" required></label><label>Authenticator code (when 2FA is on)<input name="code" inputmode="numeric" autocomplete="one-time-code"></label><button>Sign in</button></form></div>
<div id="console" hidden><div class="card"><h2>MariaDB <span id="state"></span></h2><p class="muted" id="reason"></p><button id="start" class="alt">Start</button><button id="restart">Restart</button> <button id="logout" class="alt">Sign out</button></div>
<div class="card"><h2>Disk and memory</h2><pre id="res"></pre></div><div class="card"><h2>MariaDB log</h2><pre id="log"></pre></div></div><p id="msg"></p></main>
<script>
const $=(id)=>document.getElementById(id);
const call=async(path,opts={})=>{const res=await fetch(path,{...opts,credentials:'same-origin',headers:{'Content-Type':'application/json','X-Otono-Recovery':'1'}});const data=await res.json().catch(()=>({}));if(!res.ok){const e=new Error(data?.error?.message||('Request failed ('+res.status+')'));e.status=res.status;e.code=data?.error?.code;throw e}return data};
let timer;
async function refresh(){try{const d=await call('/api/recovery/status');$('login').hidden=true;$('console').hidden=false;const s=d.status||{};
$('state').textContent=s.active||'unknown';$('state').className=s.active==='active'?'ok':'bad';$('reason').textContent=(d.error?'Panel error: '+d.error:'')+(d.agentError?' Agent: '+d.agentError:'');
$('res').textContent=(s.disk||[]).map((x)=>x.path+': '+x.free+' free of '+x.size+' ('+x.used+'% used)').join('\n')+'\n'+(s.memory||'');$('log').textContent=(s.log||[]).join('\n');
clearTimeout(timer);timer=setTimeout(refresh,10000)}catch(e){if(e.status===401){$('console').hidden=true;$('login').hidden=false}else{$('msg').textContent=e.message}}}
async function health(){try{const r=await fetch('/api/health');if(r.ok)location.replace('/')}catch(e){}setTimeout(health,5000)}
$('f').onsubmit=async(ev)=>{ev.preventDefault();const f=new FormData(ev.target);try{await call('/api/recovery/login',{method:'POST',body:JSON.stringify(Object.fromEntries(f))});$('msg').textContent='';refresh()}catch(e){$('msg').textContent=e.message}};
const act=(a)=>async()=>{$('msg').textContent=a+' requested...';try{const r=await call('/api/recovery/mariadb',{method:'POST',body:JSON.stringify({action:a})});$('msg').textContent='MariaDB: '+(r.active||'done')}catch(e){$('msg').textContent=e.message}refresh()};
$('start').onclick=act('start');$('restart').onclick=act('restart');
$('logout').onclick=async()=>{await call('/api/recovery/logout',{method:'POST'}).catch(()=>{});location.reload()};
refresh();health();
</script></body></html>`

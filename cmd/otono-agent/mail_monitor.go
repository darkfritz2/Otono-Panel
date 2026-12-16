package main

// Delivery-test monitors (the Delivery test re-run on a schedule and compared with the last
// accepted state), address and IP lookups from public sources (off until the provider turns
// them on), and a full-text search of the mail archive.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// ---- monitors ----

var (
	mailMonitorPath = mailScanDir + "/monitors.json"
	mailMonitorDir  = mailScanDir + "/monitors"
	monitorIDRE     = regexp.MustCompile(`^[0-9a-f]{12}$`)
	monitorMu       sync.Mutex // the monitors file
	monitorRunning  sync.Map   // id -> true while a run is going
)

// mailMonitor is one scheduled delivery test and its accepted state.
type mailMonitor struct {
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	Targets  []string          `json:"targets"`
	Hours    int               `json:"hours"`
	Paused   bool              `json:"paused"`
	Created  time.Time         `json:"created"`
	LastRun  time.Time         `json:"lastRun"`
	Baseline map[string]string `json:"baseline"` // target|group|name -> accepted status
	Worse    []string          `json:"worse"`    // keys worse than accepted in the last run
	Alerting []string          `json:"alerting"` // keys worse in the last two runs: the alert
}

// monitorRun is one line of a monitor's history.
type monitorRun struct {
	Time    time.Time                 `json:"time"`
	Summary map[string]map[string]int `json:"summary"` // target -> status -> count
	Worse   []string                  `json:"worse,omitempty"`
	Better  []string                  `json:"better,omitempty"`
	Errors  map[string]string         `json:"errors,omitempty"`
}

// monitorsLoad is monitorsRead for readers: an unreadable file gives an empty list.
func monitorsLoad() []*mailMonitor {
	list, _ := monitorsRead()
	return list
}

// monitorsRead: an unreadable file gives an error, so a save never overwrites it with nothing.
func monitorsRead() ([]*mailMonitor, error) {
	raw, err := readNoFollow(mailMonitorPath)
	list := []*mailMonitor{}
	if err != nil {
		return list, err
	}
	if raw != nil {
		if err := json.Unmarshal(raw, &list); err != nil {
			return []*mailMonitor{}, fmt.Errorf("%s does not parse: fix or remove it", mailMonitorPath)
		}
	}
	for _, m := range list {
		if m.Baseline == nil {
			m.Baseline = map[string]string{}
		}
	}
	return list, nil
}

func monitorsSave(list []*mailMonitor) error {
	if _, err := monitorsRead(); err != nil {
		return err
	}
	if err := os.MkdirAll(mailScanDir, 0700); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(list, "", " ")
	return writeFileAtomic(mailMonitorPath, raw, 0600)
}

// statusRank: pass and na 0, warn 1, fail 2; unknown -1 (never compared).
func statusRank(s string) int {
	switch s {
	case "warn":
		return 1
	case "fail":
		return 2
	case "unknown", "":
		return -1
	}
	return 0
}

// monitorSave {id?, name, targets[], hours, paused} (admin).
func monitorSave(payload map[string]any) (map[string]any, error) {
	name := clean(strings.TrimSpace(str(payload, "name")), 80)
	if name == "" {
		return nil, errors.New("give the monitor a name")
	}
	targets := []string{}
	if list, ok := payload["targets"].([]any); ok {
		for _, v := range list {
			t, _ := v.(string)
			t = strings.ToLower(strings.TrimSpace(t))
			if t == "" || slices.Contains(targets, t) {
				continue
			}
			if strings.Contains(t, "|") || (strings.Contains(t, "@") && !validEnvelopeSender(t)) || !domainRE.MatchString(strings.TrimSuffix(addrDomainOr(t), ".")) {
				return nil, fmt.Errorf("%q is not an address or a domain", clean(t, 80))
			}
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 || len(targets) > 20 {
		return nil, errors.New("give 1 to 20 addresses or domains")
	}
	hours := intValue(payload, "hours", 6)
	if hours < 1 || hours > 24 {
		return nil, errors.New("run every 1 to 24 hours")
	}
	monitorMu.Lock()
	defer monitorMu.Unlock()
	list := monitorsLoad()
	id := str(payload, "id")
	var m *mailMonitor
	if id != "" {
		for _, x := range list {
			if x.ID == id {
				m = x
			}
		}
		if m == nil {
			return nil, errors.New("monitor not found")
		}
	} else {
		if len(list) >= 50 {
			return nil, errors.New("at most 50 monitors")
		}
		secret, err := randomSecret()
		if err != nil {
			return nil, err
		}
		m = &mailMonitor{ID: secret[:12], Created: time.Now().UTC(), Baseline: map[string]string{}}
		list = append(list, m)
	}
	if !slices.Equal(m.Targets, targets) { // targets gone: forget their state
		for k := range m.Baseline {
			if t, _, _ := strings.Cut(k, "|"); !slices.Contains(targets, t) {
				delete(m.Baseline, k)
			}
		}
		m.Worse = slices.DeleteFunc(m.Worse, func(k string) bool { t, _, _ := strings.Cut(k, "|"); return !slices.Contains(targets, t) })
		m.Alerting = slices.DeleteFunc(m.Alerting, func(k string) bool { t, _, _ := strings.Cut(k, "|"); return !slices.Contains(targets, t) })
	}
	m.Name, m.Targets, m.Hours, m.Paused = name, targets, hours, payload["paused"] == true
	if err := monitorsSave(list); err != nil {
		return nil, err
	}
	return map[string]any{"monitor": m}, nil
}

// addrDomainOr: the domain of an address, or t itself when it is a domain.
func addrDomainOr(t string) string {
	if strings.Contains(t, "@") {
		return addrDomain(t)
	}
	return t
}

// monitorDelete removes a monitor and its history.
func monitorDelete(id string) error {
	monitorMu.Lock()
	defer monitorMu.Unlock()
	list := monitorsLoad()
	n := len(list)
	list = slices.DeleteFunc(list, func(m *mailMonitor) bool { return m.ID == id })
	if len(list) == n {
		return errors.New("monitor not found")
	}
	if err := monitorsSave(list); err != nil {
		return err
	}
	if monitorIDRE.MatchString(id) {
		_ = os.Remove(filepath.Join(mailMonitorDir, id+".jsonl"))
		_ = os.Remove(filepath.Join(mailMonitorDir, id+".last.json"))
	}
	return nil
}

// monitorAccept takes the last run as the new normal: the alert ends.
func monitorAccept(id string) error {
	monitorMu.Lock()
	defer monitorMu.Unlock()
	list := monitorsLoad()
	for _, m := range list {
		if m.ID != id {
			continue
		}
		run := monitorLastRun(id)
		for k, st := range run {
			if statusRank(st) >= 0 {
				m.Baseline[k] = st
			}
		}
		m.Worse, m.Alerting = nil, nil
		return monitorsSave(list)
	}
	return errors.New("monitor not found")
}

// monitorLastRun: the statuses of the last run, kept apart from the history (keys only).
func monitorLastRun(id string) map[string]string {
	out := map[string]string{}
	raw, _ := readNoFollow(filepath.Join(mailMonitorDir, id+".last.json"))
	if raw != nil {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

// monitorRunNow starts a run in the background (admin "Run now", or the schedule).
func monitorRunNow(id string) error {
	monitorMu.Lock()
	var m *mailMonitor
	for _, x := range monitorsLoad() {
		if x.ID == id {
			m = x
		}
	}
	monitorMu.Unlock()
	if m == nil {
		return errors.New("monitor not found")
	}
	if _, busy := monitorRunning.LoadOrStore(id, true); busy {
		return errors.New("this monitor is running already")
	}
	go func() {
		defer monitorRunning.Delete(id)
		defer func() {
			if e := recover(); e != nil {
				log.Printf("mail monitor %s: %v", id, e)
			}
		}()
		monitorExecute(m)
	}()
	return nil
}

// monitorExecute runs the delivery test for each target and compares the results with the
// accepted baseline. A check must be worse in two runs in a row before it alerts.
func monitorExecute(snap *mailMonitor) {
	states := map[string]string{}
	run := monitorRun{Time: time.Now().UTC(), Summary: map[string]map[string]int{}, Errors: map[string]string{}}
	for _, target := range snap.Targets {
		out, err := mailDelivery(map[string]any{"target": target, "fresh": true}, nil)
		if err != nil {
			run.Errors[target] = err.Error()
			continue
		}
		counts := map[string]int{}
		checks, _ := out["checks"].([]dcheck)
		for _, c := range checks {
			counts[c.Status]++
			states[target+"|"+c.Group+"|"+c.Name] = c.Status
		}
		run.Summary[target] = counts
	}
	monitorMu.Lock()
	defer monitorMu.Unlock()
	list := monitorsLoad()
	var m *mailMonitor
	for _, x := range list {
		if x.ID == snap.ID {
			m = x
		}
	}
	if m == nil {
		return
	} // deleted meanwhile
	if m.Baseline == nil {
		m.Baseline = map[string]string{}
	}
	worse := []string{}
	for k, st := range states {
		r := statusRank(st)
		if r < 0 {
			continue
		} // unknown never alerts
		base, ok := m.Baseline[k]
		switch {
		case !ok || statusRank(base) < 0:
			m.Baseline[k] = st
		case r > statusRank(base):
			worse = append(worse, k)
		case r < statusRank(base):
			m.Baseline[k] = st // better: the new normal
			run.Better = append(run.Better, k+": "+base+" → "+st)
		}
	}
	slices.Sort(worse)
	alerting := []string{}
	for _, k := range worse {
		if slices.Contains(m.Worse, k) || slices.Contains(m.Alerting, k) {
			alerting = append(alerting, k)
		} // two runs in a row
		run.Worse = append(run.Worse, k+": "+m.Baseline[k]+" → "+states[k])
	}
	// A check that could not be tested (unknown, or the target failed) keeps its alert.
	for _, k := range m.Alerting {
		if slices.Contains(alerting, k) {
			continue
		}
		t, _, _ := strings.Cut(k, "|")
		if st, ok := states[k]; (ok && statusRank(st) < 0) || run.Errors[t] != "" {
			alerting = append(alerting, k)
		}
	}
	slices.Sort(run.Better)
	m.Worse, m.Alerting, m.LastRun = worse, alerting, run.Time
	if len(run.Errors) == 0 {
		run.Errors = nil
	}
	if err := monitorsSave(list); err != nil {
		log.Printf("mail monitor: %v", err)
	}
	if err := os.MkdirAll(mailMonitorDir, 0700); err != nil {
		return
	}
	raw, _ := json.Marshal(states)
	_ = writeFileAtomic(filepath.Join(mailMonitorDir, m.ID+".last.json"), raw, 0600)
	monitorAppend(m.ID, run)
}

// monitorAppend adds a run to the history: the last 200, at most 90 days.
func monitorAppend(id string, run monitorRun) {
	path := filepath.Join(mailMonitorDir, id+".jsonl")
	runs := monitorHistory(id)
	runs = append(runs, run)
	cut := time.Now().AddDate(0, 0, -90)
	runs = slices.DeleteFunc(runs, func(r monitorRun) bool { return r.Time.Before(cut) })
	if len(runs) > 200 {
		runs = runs[len(runs)-200:]
	}
	var b strings.Builder
	for _, r := range runs {
		line, _ := json.Marshal(r)
		b.Write(line)
		b.WriteByte('\n')
	}
	if err := writeFileAtomic(path, []byte(b.String()), 0600); err != nil {
		log.Printf("mail monitor history: %v", err)
	}
}

// monitorHistory reads a monitor's runs, oldest first. The id is checked: it is a file name.
func monitorHistory(id string) []monitorRun {
	runs := []monitorRun{}
	if !monitorIDRE.MatchString(id) {
		return runs
	}
	raw, _ := readNoFollow(filepath.Join(mailMonitorDir, id+".jsonl"))
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		var r monitorRun
		if json.Unmarshal(sc.Bytes(), &r) == nil {
			runs = append(runs, r)
		}
	}
	return runs
}

// monitorList: every monitor with its state, for the panel.
func monitorList() map[string]any {
	monitorMu.Lock()
	defer monitorMu.Unlock()
	items := []map[string]any{}
	for _, m := range monitorsLoad() {
		_, running := monitorRunning.Load(m.ID)
		next := ""
		if !m.Paused {
			next = m.LastRun.Add(time.Duration(m.Hours) * time.Hour).Format(time.RFC3339)
		}
		items = append(items, map[string]any{"id": m.ID, "name": m.Name, "targets": m.Targets, "hours": m.Hours, "paused": m.Paused, "lastRun": m.LastRun, "next": next, "running": running, "worse": m.Worse, "alerting": m.Alerting})
	}
	return map[string]any{"items": items}
}

// monitorsDue runs every monitor whose time has come, one after the other.
func monitorsDue() {
	monitorMu.Lock()
	due := []*mailMonitor{}
	for _, m := range monitorsLoad() {
		if !m.Paused && time.Since(m.LastRun) >= time.Duration(m.Hours)*time.Hour {
			due = append(due, m)
		}
	}
	monitorMu.Unlock()
	for _, m := range due {
		if _, busy := monitorRunning.LoadOrStore(m.ID, true); busy {
			continue
		}
		func() {
			defer monitorRunning.Delete(m.ID)
			defer func() {
				if e := recover(); e != nil {
					log.Printf("mail monitor %s: %v", m.ID, e)
				}
			}()
			monitorExecute(m)
		}()
	}
}

// monitorAlerts: the alert of the monitoring scheduler while a check stays worse.
func monitorAlerts() []map[string]any {
	monitorMu.Lock()
	defer monitorMu.Unlock()
	parts := []string{}
	for _, m := range monitorsLoad() {
		if len(m.Alerting) == 0 || m.Paused {
			continue
		}
		keys := []string{}
		for _, k := range m.Alerting {
			keys = append(keys, strings.ReplaceAll(k, "|", " "))
		}
		parts = append(parts, m.Name+": "+strings.Join(keys, "; "))
	}
	if len(parts) == 0 {
		return nil
	}
	return []map[string]any{{"kind": "mail_monitor", "message": truncate("Delivery monitor got worse (accept it in Mail filtering, Delivery and DNS): "+strings.Join(parts, " | "), 480)}}
}

// ---- lookups (public sources) ----

var (
	lookupCache = struct {
		sync.Mutex
		m      map[string]lookupEntry
		recent []time.Time
	}{m: map[string]lookupEntry{}}
	lookupSlots = make(chan struct{}, 2)
	lookupHTTP  = &http.Client{
		Timeout:       15 * time.Second,
		Transport:     &http.Transport{Proxy: nil, DialContext: guardedDialer(8*time.Second, "443").DialContext, TLSHandshakeTimeout: 8 * time.Second, MaxResponseHeaderBytes: 32 << 10},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	rdapBoot = struct {
		sync.Mutex
		at   map[string]time.Time
		data map[string][][2][]string
	}{at: map[string]time.Time{}, data: map[string][][2][]string{}}
)

// lookupEntry is a cached lookup answer.
type lookupEntry struct {
	at  time.Time
	ttl time.Duration
	out map[string]any
}

// httpGet: https only, public addresses, port 443, no redirects, at most 256 KB.
func httpGet(ctx context.Context, rawURL string, accept string) (int, []byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Port() != "" && u.Port() != "443" {
		return 0, nil, errors.New("only https URLs on port 443")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "mail-panel-lookup/1")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	res, err := lookupHTTP.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 256<<10))
	return res.StatusCode, body, err
}

// rdapServer: the RDAP base URL for a domain's TLD or an IP, from IANA's bootstrap files.
func rdapServer(ctx context.Context, kind, key string) (string, error) {
	rdapBoot.Lock()
	services, ok := rdapBoot.data[kind]
	fresh := ok && time.Since(rdapBoot.at[kind]) < 24*time.Hour
	rdapBoot.Unlock()
	if !fresh {
		code, body, err := httpGet(ctx, "https://data.iana.org/rdap/"+kind+".json", "application/json")
		if err != nil || code != 200 {
			if !ok {
				return "", fmt.Errorf("IANA RDAP list: %v %d", err, code)
			}
		} else {
			var boot struct {
				Services [][2][]string `json:"services"`
			}
			if json.Unmarshal(body, &boot) == nil && len(boot.Services) > 0 {
				services = boot.Services
				rdapBoot.Lock()
				rdapBoot.data[kind], rdapBoot.at[kind] = services, time.Now()
				rdapBoot.Unlock()
			}
		}
	}
	best, bestBits := "", -1
	for _, s := range services {
		for _, entry := range s[0] {
			match, bits := false, 0
			if kind == "dns" {
				match, bits = strings.EqualFold(entry, key), len(entry)
			} else if p, err := netip.ParsePrefix(entry); err == nil {
				if a, err := netip.ParseAddr(key); err == nil && p.Contains(a.Unmap()) {
					match, bits = true, p.Bits()
				}
			}
			if match && bits > bestBits && len(s[1]) > 0 {
				best, bestBits = s[1][0], bits
				for _, u := range s[1] {
					if strings.HasPrefix(u, "https://") {
						best = u
						break
					}
				}
			}
		}
	}
	if best == "" {
		return "", errors.New("no RDAP server is known for it")
	}
	return strings.TrimSuffix(best, "/") + "/", nil
}

// rdapReply holds the parts of an RDAP domain or IP answer that the report shows.
type rdapReply struct {
	Name    string   `json:"name"`
	Handle  string   `json:"handle"`
	Country string   `json:"country"`
	Status  []string `json:"status"`
	Start   string   `json:"startAddress"`
	End     string   `json:"endAddress"`
	Events  []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Entities []rdapEntity `json:"entities"`
}

type rdapEntity struct {
	Roles    []string     `json:"roles"`
	Vcard    []any        `json:"vcardArray"`
	Entities []rdapEntity `json:"entities"`
}

// vcardValue: one property (fn, email) of a jCard.
func vcardValue(v []any, prop string) string {
	if len(v) < 2 {
		return ""
	}
	props, _ := v[1].([]any)
	for _, p := range props {
		f, _ := p.([]any)
		if len(f) >= 4 && f[0] == prop {
			if s, ok := f[3].(string); ok {
				return s
			}
		}
	}
	return ""
}

// rdapEntities collects one name per role (registrar, registrant, abuse), two levels deep.
func rdapEntities(list []rdapEntity, out map[string]string, depth int) {
	for _, e := range list {
		for _, role := range e.Roles {
			if _, seen := out[role]; seen {
				continue
			}
			name, mail := vcardValue(e.Vcard, "fn"), vcardValue(e.Vcard, "email")
			if mail != "" {
				name = strings.TrimSpace(name + " <" + mail + ">")
			}
			if name != "" {
				out[role] = clean(name, 160)
			}
		}
		if depth < 2 {
			rdapEntities(e.Entities, out, depth+1)
		}
	}
}

// lookupLimit returns a cached answer, or a store function that the caller must call with
// the result (it also frees the slot). Three new lookups a minute, two at a time.
func lookupLimit(key string) (map[string]any, func(map[string]any, time.Duration), error) {
	lookupCache.Lock()
	if e, ok := lookupCache.m[key]; ok && time.Since(e.at) < e.ttl {
		lookupCache.Unlock()
		out := map[string]any{"cached": true}
		for k, v := range e.out {
			out[k] = v
		}
		return out, nil, nil
	}
	recent := []time.Time{}
	for _, t := range lookupCache.recent {
		if time.Since(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) >= 3 {
		lookupCache.Unlock()
		return nil, nil, errors.New("3 lookups a minute: wait a moment")
	}
	lookupCache.recent = append(recent, time.Now())
	for k, e := range lookupCache.m {
		if time.Since(e.at) > e.ttl {
			delete(lookupCache.m, k)
		}
	}
	lookupCache.Unlock()
	select {
	case lookupSlots <- struct{}{}:
	case <-time.After(20 * time.Second):
		return nil, nil, errors.New("other lookups are running: try again")
	}
	store := func(out map[string]any, ttl time.Duration) {
		<-lookupSlots
		if out == nil {
			return
		}
		lookupCache.Lock()
		lookupCache.m[key] = lookupEntry{at: time.Now(), ttl: ttl, out: out}
		lookupCache.Unlock()
	}
	return nil, store, nil
}

// lookupEmail {email} (admin, when turned on): what public sources say about an address.
func lookupEmail(cfg scanConfig, payload map[string]any) (map[string]any, error) {
	if !cfg.LookupEnabled {
		return nil, errors.New("lookups are off: turn them on in the filter's server settings")
	}
	email := strings.ToLower(strings.TrimSpace(str(payload, "email")))
	domain := addrDomain(email)
	if !validEnvelopeSender(email) || !digNameRE.MatchString(domain) {
		return nil, errors.New("give an email address")
	}
	cached, store, err := lookupLimit("email|" + email)
	if cached != nil || err != nil {
		return cached, err
	}
	var out map[string]any
	defer func() { store(out, time.Hour) }()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	r := &dreport{}
	var wg sync.WaitGroup
	run := func(f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if e := recover(); e != nil {
					r.add("presence", "Internal error", "unknown", fmt.Sprint(e), "")
				}
			}()
			f()
		}()
	}
	run(func() {
		mx, err := net.DefaultResolver.LookupMX(ctx, domain)
		switch {
		case err != nil && !isNotFound(err):
			r.add("domain", "MX", "unknown", err.Error(), "")
		case len(mx) == 0 || (len(mx) == 1 && mx[0].Host == "."):
			r.add("domain", "MX", "fail", "the domain receives no mail", "")
		default:
			hosts := []string{}
			for _, m := range mx {
				hosts = append(hosts, strings.TrimSuffix(m.Host, "."))
			}
			r.add("domain", "MX", "pass", strings.Join(hosts, ", "), "")
		}
	})
	run(func() {
		org := orgOf(domain)
		tld := org[strings.LastIndex(org, ".")+1:]
		base, err := rdapServer(ctx, "dns", tld)
		if err != nil {
			r.add("domain", "Registration (RDAP)", "unknown", err.Error(), "")
			return
		}
		code, body, err := httpGet(ctx, base+"domain/"+url.PathEscape(org), "application/rdap+json")
		var d rdapReply
		if err != nil || code != 200 || json.Unmarshal(body, &d) != nil {
			r.add("domain", "Registration of "+org, "unknown", fmt.Sprintf("RDAP answer %d %v", code, err), "")
			return
		}
		ev := []string{}
		for _, e := range d.Events {
			if e.Action == "registration" || e.Action == "expiration" || e.Action == "last changed" {
				ev = append(ev, e.Action+" "+clean(e.Date, 30))
			}
			if e.Action == "registration" {
				if t, err := time.Parse(time.RFC3339, e.Date); err == nil && time.Since(t) < 30*24*time.Hour {
					r.add("domain", "Domain age", "warn", "registered "+t.Format("2006-01-02")+": less than 30 days ago", "New domains are common in fraud.")
				}
			}
		}
		roles := map[string]string{}
		rdapEntities(d.Entities, roles, 0)
		if v := roles["registrar"]; v != "" {
			ev = append(ev, "registrar "+v)
		}
		r.add("domain", "Registration of "+org, "pass", strings.Join(ev, "; "), "")
	})
	run(func() {
		sum := sha256.Sum256([]byte(email))
		code, _, err := httpGet(ctx, "https://gravatar.com/avatar/"+hex.EncodeToString(sum[:])+"?d=404&s=40", "")
		switch {
		case err != nil:
			r.add("presence", "Gravatar", "unknown", err.Error(), "")
		case code == 200:
			r.add("presence", "Gravatar", "pass", "the address has a Gravatar picture", "")
		case code == 404:
			r.add("presence", "Gravatar", "na", "no Gravatar picture", "")
		default:
			r.add("presence", "Gravatar", "unknown", fmt.Sprintf("answer %d", code), "")
		}
	})
	run(func() {
		code, _, err := httpGet(ctx, "https://keys.openpgp.org/vks/v1/by-email/"+url.PathEscape(email), "")
		switch {
		case err != nil:
			r.add("presence", "OpenPGP key", "unknown", err.Error(), "")
		case code == 200:
			r.add("presence", "OpenPGP key", "pass", "a verified key is published on keys.openpgp.org", "")
		case code == 404:
			r.add("presence", "OpenPGP key", "na", "no key on keys.openpgp.org", "")
		default:
			r.add("presence", "OpenPGP key", "unknown", fmt.Sprintf("answer %d", code), "")
		}
	})
	run(func() {
		code, body, err := httpGet(ctx, "https://api.github.com/search/users?q="+url.QueryEscape(email+" in:email"), "application/vnd.github+json")
		var res struct {
			Total int `json:"total_count"`
			Items []struct {
				Login string `json:"login"`
			} `json:"items"`
		}
		switch {
		case err != nil:
			r.add("presence", "GitHub", "unknown", err.Error(), "")
		case code != 200 || json.Unmarshal(body, &res) != nil:
			r.add("presence", "GitHub", "unknown", fmt.Sprintf("answer %d (GitHub allows a few searches a minute)", code), "")
		case res.Total == 0:
			r.add("presence", "GitHub", "na", "no account shows this address publicly", "")
		default:
			logins := []string{}
			for i, it := range res.Items {
				if i < 3 {
					logins = append(logins, clean(it.Login, 40))
				}
			}
			r.add("presence", "GitHub", "pass", "public address of "+strings.Join(logins, ", "), "")
		}
	})
	wg.Wait()
	out = reportOut(r, "email", map[string]any{"email": email, "domain": domain})
	return out, nil
}

var geoTemplateRE = regexp.MustCompile(`^https://[a-zA-Z0-9.\-]+(/[^\s{}]*)?\{ip\}[^\s{}]*$`)

// lookupIP {ip} (admin, when turned on): reverse DNS, the network's owner (RDAP), blocklists and,
// if a location service is set, where it is.
func lookupIP(cfg scanConfig, payload map[string]any) (map[string]any, error) {
	if !cfg.LookupEnabled {
		return nil, errors.New("lookups are off: turn them on in the filter's server settings")
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(str(payload, "ip")))
	if err != nil || ip.Zone() != "" {
		return nil, errors.New("give an IP address")
	}
	ip = ip.Unmap()
	if !publicAddr(ip) {
		return nil, errors.New("not a public address")
	}
	cached, store, err := lookupLimit("ip|" + ip.String())
	if cached != nil || err != nil {
		return cached, err
	}
	var out map[string]any
	defer func() { store(out, time.Hour) }()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	r := &dreport{}
	facts := map[string]any{"ip": ip.String()}
	var wg sync.WaitGroup
	var factsMu sync.Mutex
	run := func(f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if e := recover(); e != nil {
					r.add("network", "Internal error", "unknown", fmt.Sprint(e), "")
				}
			}()
			f()
		}()
	}
	run(func() {
		names, err := net.DefaultResolver.LookupAddr(ctx, ip.String())
		if err != nil || len(names) == 0 {
			r.add("network", "Reverse DNS", "warn", "no PTR record", "")
			return
		}
		name := strings.TrimSuffix(names[0], ".")
		addrs, _ := net.DefaultResolver.LookupHost(ctx, name)
		st, ev := "warn", name+" (does not resolve back to the IP)"
		if slices.Contains(addrs, ip.String()) {
			st, ev = "pass", name
		}
		r.add("network", "Reverse DNS", st, ev, "")
	})
	run(func() {
		kind := "ipv4"
		if ip.Is6() {
			kind = "ipv6"
		}
		base, err := rdapServer(ctx, kind, ip.String())
		if err != nil {
			r.add("network", "Owner (RDAP)", "unknown", err.Error(), "")
			return
		}
		code, body, err := httpGet(ctx, base+"ip/"+ip.String(), "application/rdap+json")
		var d rdapReply
		if err != nil || code != 200 || json.Unmarshal(body, &d) != nil {
			r.add("network", "Owner (RDAP)", "unknown", fmt.Sprintf("RDAP answer %d %v", code, err), "")
			return
		}
		roles := map[string]string{}
		rdapEntities(d.Entities, roles, 0)
		ev := clean(strings.TrimSpace(d.Name+" "+d.Handle), 120)
		if d.Start != "" {
			ev += ", " + clean(d.Start+" – "+d.End, 100)
		}
		if d.Country != "" {
			ev += ", " + clean(d.Country, 10)
		}
		for _, role := range []string{"registrant", "abuse"} {
			if v := roles[role]; v != "" {
				ev += "; " + role + ": " + v
			}
		}
		r.add("network", "Owner (RDAP)", "pass", ev, "")
	})
	run(func() { checkIPLists(ctx, r, "IP", ip, false) })
	if cfg.GeoIPURL != "" {
		run(func() {
			geoCache.Lock()
			if e, ok := geoCache.m[ip.String()]; ok && time.Since(e.at) < 30*24*time.Hour {
				geoCache.Unlock()
				factsMu.Lock()
				facts["location"] = e.out
				factsMu.Unlock()
				return
			}
			geoCache.Unlock()
			code, body, err := httpGet(ctx, strings.ReplaceAll(cfg.GeoIPURL, "{ip}", ip.String()), "application/json")
			var raw map[string]any
			if err != nil || code != 200 || json.Unmarshal(body, &raw) != nil {
				r.add("network", "Location", "unknown", fmt.Sprintf("location service answer %d %v", code, err), "")
				return
			}
			loc := map[string]any{}
			for k, v := range raw {
				switch v.(type) {
				case string, float64, bool:
					if len(loc) < 20 {
						loc[clean(k, 40)] = v
						if s, ok := v.(string); ok {
							loc[clean(k, 40)] = clean(s, 120)
						}
					}
				}
			}
			geoCache.Lock()
			if len(geoCache.m) > 5000 {
				geoCache.m = map[string]lookupEntry{}
			}
			geoCache.m[ip.String()] = lookupEntry{at: time.Now(), out: loc}
			geoCache.Unlock()
			factsMu.Lock()
			facts["location"] = loc
			factsMu.Unlock()
		})
	}
	wg.Wait()
	out = reportOut(r, "ip", facts)
	return out, nil
}

var geoCache = struct {
	sync.Mutex
	m map[string]lookupEntry
}{m: map[string]lookupEntry{}}

// ---- archive search ----

// Two searches at once; one per caller, and an account waits 10 s between searches.
var archiveSearches = struct {
	sync.Mutex
	slots   chan struct{}
	running map[string]bool
	last    map[string]time.Time
}{slots: make(chan struct{}, 2), running: map[string]bool{}, last: map[string]time.Time{}}

// archiveSearch {q?, from?, to?, subject?, days} over the archive, newest first. Metadata is
// filtered (scope first) before any message is opened; limits on files, bytes and time; one
// search at a time.
func archiveSearch(cfg scanConfig, scope map[string]bool, payload map[string]any) (map[string]any, error) {
	q := strings.ToLower(strings.TrimSpace(str(payload, "q")))
	from := strings.ToLower(strings.TrimSpace(str(payload, "from")))
	to := strings.ToLower(strings.TrimSpace(str(payload, "to")))
	subject := strings.ToLower(strings.TrimSpace(str(payload, "subject")))
	if len(q) > 200 || len(from) > 320 || len(to) > 320 || len(subject) > 200 {
		return nil, errors.New("search terms are too long")
	}
	if q == "" && from == "" && to == "" && subject == "" {
		return nil, errors.New("give something to search for")
	}
	if q != "" && len(q) < 3 {
		return nil, errors.New("search text: at least 3 characters")
	}
	days := intValue(payload, "days", 7)
	if days < 1 || days > 31 {
		return nil, errors.New("search 1 to 31 days back")
	}
	who := "admin"
	if scope != nil {
		who = "account:" + str(payload, "account")
	}
	archiveSearches.Lock()
	if archiveSearches.running[who] || (scope != nil && time.Since(archiveSearches.last[who]) < 10*time.Second) {
		archiveSearches.Unlock()
		return nil, errors.New("a search is running or just ran: try again in a few seconds")
	}
	select {
	case archiveSearches.slots <- struct{}{}:
	default:
		archiveSearches.Unlock()
		return nil, errors.New("other archive searches are running: try again shortly")
	}
	archiveSearches.running[who] = true
	for k, t := range archiveSearches.last {
		if time.Since(t) > time.Minute {
			delete(archiveSearches.last, k)
		}
	}
	archiveSearches.Unlock()
	defer func() {
		archiveSearches.Lock()
		delete(archiveSearches.running, who)
		archiveSearches.last[who] = time.Now()
		archiveSearches.Unlock()
		<-archiveSearches.slots
	}()
	const maxFiles, maxBytes, maxHits = 20000, 300 << 20, 200
	deadline := time.Now().Add(45 * time.Second)
	cutoff := time.Now().UTC().AddDate(0, 0, -days+1).Format("20060102")
	dirs, _ := os.ReadDir(mailScanArchiveDir)
	names := []string{}
	for _, d := range dirs {
		if d.IsDir() && len(d.Name()) == 8 && d.Name() >= cutoff {
			names = append(names, d.Name())
		}
	}
	slices.Sort(names)
	slices.Reverse(names)
	items := []scanMeta{}
	scanned, opened, read, stopped := 0, 0, 0, ""
	for _, day := range names {
		files, _ := os.ReadDir(filepath.Join(mailScanArchiveDir, day))
		metas := []scanMeta{}
		for _, f := range files {
			if stopped != "" {
				break
			}
			base, ok := strings.CutSuffix(f.Name(), ".json")
			if !ok {
				continue
			}
			if time.Now().After(deadline) {
				stopped = "time"
				break
			}
			raw, err := readNoFollow(filepath.Join(mailScanArchiveDir, day, f.Name()))
			var m scanMeta
			if err != nil || raw == nil || json.Unmarshal(raw, &m) != nil || !inScope(scope, m.Domain) {
				continue
			}
			if scanned++; scanned > maxFiles {
				stopped = "files"
				break
			} // the caller's own messages only
			if from != "" && !strings.Contains(m.From, from) && !strings.Contains(m.Sender, from) {
				continue
			}
			if to != "" && !strings.Contains(m.Recipient, to) {
				continue
			}
			if subject != "" && !strings.Contains(strings.ToLower(m.Subject), subject) {
				continue
			}
			m.Archive = day + "-" + base
			if q != "" {
				if read > maxBytes {
					stopped = "size"
					break
				}
				body, err := readNoFollow(filepath.Join(mailScanArchiveDir, day, base+".eml"))
				if err != nil || body == nil {
					continue
				}
				opened++
				read += len(body)
				if !strings.Contains(strings.ToLower(string(body)), q) {
					continue
				}
			}
			metas = append(metas, listReason(cfg, scope, m))
		}
		slices.SortFunc(metas, func(a, b scanMeta) int { return strings.Compare(b.Time, a.Time) })
		for _, m := range metas {
			if len(items) < maxHits {
				items = append(items, m)
			}
		}
		if len(items) >= maxHits {
			stopped = "hits"
		}
		if stopped != "" {
			break
		}
	}
	return map[string]any{"items": items, "scanned": scanned, "opened": opened, "stopped": stopped, "days": days}, nil
}

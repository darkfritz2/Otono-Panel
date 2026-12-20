package worker

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

func TestCheckIPPairs(t *testing.T) {
	good, err := CheckIPPairs([]IPPair{{" 192.0.2.1 ", "198.51.100.1"}, {"2001:DB8:0::1", "2001:db8::2"}, {"::ffff:192.0.2.3", "198.51.100.3"}})
	if err != nil || fmt.Sprint(good) != "[{192.0.2.1 198.51.100.1} {2001:db8::1 2001:db8::2} {192.0.2.3 198.51.100.3}]" {
		t.Fatalf("%v %v", good, err)
	}
	for want, pairs := range map[string][]IPPair{
		"1 to 64":     {},
		"not an":      {{"192.0.2.1", "198.51.100"}},
		"\"127.0.0.1": {{"127.0.0.1", "198.51.100.1"}},
		"\"0.0.0.0":   {{"192.0.2.1", "0.0.0.0"}},
		"\"fe80":      {{"fe80::1", "2001:db8::1"}},
		"same":        {{"192.0.2.1", "192.0.2.1"}},
		"needs a new": {{"192.0.2.1", "2001:db8::1"}},
		"twice":       {{"192.0.2.1", "198.51.100.1"}, {"192.0.2.1", "198.51.100.2"}},
		"two old":     {{"192.0.2.1", "198.51.100.1"}, {"192.0.2.2", "198.51.100.1"}},
		"two moves":   {{"192.0.2.1", "192.0.2.2"}, {"192.0.2.2", "192.0.2.1"}},
	} {
		if _, err := CheckIPPairs(pairs); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: %v, want %q", pairs, err, want)
		}
	}
	if _, err := CheckIPPairs([]IPPair{{"192.0.2.1", "192.0.2.2"}, {"192.0.2.2", "192.0.2.3"}}); err == nil {
		t.Error("a chain was accepted")
	}
}

func TestMoveSPF(t *testing.T) {
	m := ipPairMap([]IPPair{{"192.0.2.1", "198.51.100.1"}, {"2001:db8::1", "2001:db8:2::1"}})
	old := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	for _, c := range []struct {
		name, in, want string
		keep           []netip.Addr
		host           bool
		ranges         int
	}{
		{"several mechanisms", "v=spf1 a mx ip4:192.0.2.1 ip4:192.0.2.10 include:_spf.example.com -all", "v=spf1 a mx ip4:198.51.100.1 ip4:192.0.2.10 include:_spf.example.com -all", nil, true, 0},
		{"qualifiers, /32, capitals", "v=spf1 ~IP4:192.0.2.1/32 -ip6:2001:DB8:0:0::1 ?all", "v=spf1 ~ip4:198.51.100.1 -ip6:2001:db8:2::1 ?all", nil, true, 0},
		{"a network stays", "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 ~all", "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 ~all", nil, true, 2},
		{"not named", "v=spf1  a   mx ~all", "v=spf1  a   mx ~all", nil, true, 0},
		{"the new one is there", "v=spf1 ip4:192.0.2.1 ip4:198.51.100.1 ~all", "v=spf1 ip4:198.51.100.1 ~all", nil, true, 0},
		{"one quoted string", `"v=spf1 ip4:192.0.2.1 ~all"`, `"v=spf1 ip4:198.51.100.1 ~all"`, nil, true, 0},
		{"split inside the address", `"v=spf1 mx ip4:192.0" ".2.1 ~all"`, `"v=spf1 mx ip4:198.51.100.1 ~all"`, nil, true, 0},
		{"quoted, not named", `"v=spf1 mx" " ~all"`, `"v=spf1 mx" " ~all"`, nil, true, 0},
		{"another TXT", "site-verification=192.0.2.1", "site-verification=192.0.2.1", nil, true, 0},
		{"mail still leaves from the old one", "v=spf1 ip4:192.0.2.1 ~all", "v=spf1 ip4:198.51.100.1 ip4:192.0.2.1 ~all", old, true, 0},
		{"a covered the old one", "v=spf1 a mx ~all", "v=spf1 ip4:198.51.100.1 ip4:192.0.2.1 a mx ~all", old, true, 0},
		{"a of a zone that does not move", "v=spf1 a mx ~all", "v=spf1 a mx ~all", old, false, 0},
		{"a network covers it", "v=spf1 a ip4:192.0.2.0/24 ~all", "v=spf1 a ip4:192.0.2.0/24 ~all", old, true, 1},
		{"only include", "v=spf1 include:x.example.com ~all", "v=spf1 include:x.example.com ~all", old, true, 0},
	} {
		got, ranges := moveSPF(c.in, m, c.keep, c.host)
		if got != c.want || len(ranges) != c.ranges {
			t.Errorf("%s: %s %v", c.name, got, ranges)
		}
		if again, _ := moveSPF(got, m, c.keep, c.host); again != got {
			t.Errorf("%s: a second run changed it to %s", c.name, again)
		}
	}
	long := `"v=spf1 ip4:192.0.2.1 ` + strings.Repeat("include:spf.example.com ", 12) + `-all"`
	got, _ := moveSPF(long, m, nil, true)
	parts := strings.Split(strings.Trim(got, `"`), `" "`)
	if len(parts) != 2 || len(parts[0]) != 255 || !strings.HasPrefix(strings.Join(parts, ""), "v=spf1 ip4:198.51.100.1 include") || !strings.HasSuffix(got, `-all"`) {
		t.Errorf("long: %d parts %s", len(parts), got)
	}
}

func TestMoveSetting(t *testing.T) {
	m := ipPairMap([]IPPair{{"192.0.2.1", "198.51.100.1"}})
	for in, want := range map[string]string{
		`"192.0.2.1"`:  `"198.51.100.1"`,
		`"192.0.2.10"`: `"192.0.2.10"`,
		`{"a":1}`:      `{"a":1}`,
		`[{"name":"@","type":"A","content":"{ip}","ttl":300}]`: `[{"name":"@","type":"A","content":"{ip}","ttl":300}]`,
		`[{"content":"192.0.2.1","ttl":300}]`:                  `[{"content":"198.51.100.1","ttl":300}]`,
	} {
		if got := moveSetting(in, m, nil); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

// moveAgent is an agent that answers network.move, dns.apply and nothing else. It refuses the zone
// named in broken, as named-checkzone would.
type moveAgent struct {
	sync.Mutex
	broken  string
	sources []string
	layout  map[string]string
	files   string            // the address in /etc/hosts
	zones   map[string]string // domain -> its records
	serials map[string]float64
}

func (a *moveAgent) answer(op string, p map[string]any) (map[string]any, error) {
	a.Lock()
	defer a.Unlock()
	if op == "dns.apply" {
		domain := p["domain"].(string)
		if domain == a.broken {
			return nil, errors.New("named-checkzone: bad zone")
		}
		if a.serials[domain] >= p["serial"].(float64) {
			return nil, errors.New("the serial did not grow")
		}
		a.serials[domain] = p["serial"].(float64)
		text := ""
		for _, r := range p["records"].([]any) {
			m := r.(map[string]any)
			text += fmt.Sprintf("%v %v %v %v\n", m["name"], m["ttl"], m["type"], m["content"])
		}
		a.zones[domain] = text
		return map[string]any{}, nil
	}
	if op != "network.move" {
		return map[string]any{}, nil
	}
	switch p["action"] {
	case "status":
		return map[string]any{"sources": a.sources}, nil
	case "layout":
		a.layout[p["username"].(string)] = p["ipAddress"].(string)
	case "files":
		for _, v := range p["pairs"].([]any) {
			if m := v.(map[string]any); m["from"] == a.files {
				old := a.files
				a.files = m["to"].(string)
				return map[string]any{"changes": []any{map[string]any{"kind": "hosts", "old": old, "new": a.files}}}, nil
			}
		}
	}
	return map[string]any{}, nil
}

func (a *moveAgent) listen(t *testing.T) string {
	dir, err := os.MkdirTemp("", "zz-agent") // t.TempDir may be too long for a socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	l, err := net.Listen("unix", filepath.Join(dir, "a.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				line, err := bufio.NewReader(conn).ReadBytes('\n')
				var req struct {
					Op      string         `json:"op"`
					Payload map[string]any `json:"payload"`
				}
				if err != nil || json.Unmarshal(line, &req) != nil {
					return
				}
				result, err := a.answer(req.Op, req.Payload)
				out := map[string]any{"ok": err == nil, "result": result}
				if err != nil {
					out["error"] = err.Error()
				}
				raw, _ := json.Marshal(out)
				_, _ = conn.Write(append(raw, '\n'))
			}()
		}
	}()
	return "unix://" + l.Addr().String()
}

// TestIPMoveLive runs the whole move against an empty scratch database whose name starts with zz.
func TestIPMoveLive(t *testing.T) {
	dsn := os.Getenv("OTONO_TEST_DSN")
	if dsn == "" {
		t.Skip("OTONO_TEST_DSN not set")
	}
	if _, name, _ := strings.Cut(dsn, ")/"); !strings.HasPrefix(name, "zz") {
		t.Fatal("OTONO_TEST_DSN must name a database that starts with zz")
	}
	st, err := store.Open(config.Config{DSN: dsn, AdminPassword: security.RandomToken(24)})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	db := st.DB
	exec := func(q string, args ...any) int64 {
		t.Helper()
		res, err := db.Exec(q, args...)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	scalar := func(q string, args ...any) (v string) {
		t.Helper()
		if err := db.QueryRow(q, args...).Scan(&v); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return v
	}
	const from, to, other, from6, to6 = "192.0.2.1", "198.51.100.1", "203.0.113.9", "2001:db8::1", "2001:db8:2::1"
	agent := &moveAgent{sources: []string{from}, layout: map[string]string{}, files: from, zones: map[string]string{}, serials: map[string]float64{}}
	exec("DELETE FROM jobs")
	exec("UPDATE nodes SET endpoint=?,is_local=1", agent.listen(t))
	_ = st.SetSetting("server.ip", from)
	account := func(name, status, ip string) int64 {
		uid := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES (?,?,'x','account','active')", name, name+"@example.invalid")
		return exec(`INSERT INTO accounts(user_id,package_id,node_id,feature_list_id,domain,username,home_dir,status,ip_address)
			VALUES (?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),(SELECT MIN(id) FROM feature_lists),?,?,?,?,?)`, uid, name+".test", name, "/home/"+name, status, ip)
	}
	one, two, failed, elsewhere := account("zzone", "active", from), account("zztwo", "active", from), account("zzfail", "failed", from), account("zzelse", "active", other)
	zone := func(owner int64, domain string, records ...string) {
		id := exec("INSERT INTO dns_zones(account_id,node_id,domain,primary_ns,admin_email,serial,status) VALUES (?,(SELECT MIN(id) FROM nodes),?,?,?,1,'active')", owner, domain, "ns1.zzone.test", "hostmaster@"+domain)
		for _, r := range records {
			f := strings.SplitN(r, " ", 4)
			exec("INSERT INTO dns_records(zone_id,name,ttl,type,content) VALUES (?,?,?,?,?)", id, f[0], f[1], f[2], f[3])
		}
	}
	zone(one, "zzone.test", "@ 14400 NS ns1.zzone.test", "@ 14400 A "+from, "ns1 14400 A "+from, "shop 600 A "+other, "@ 3600 AAAA 2001:DB8:0::1", "@ 14400 TXT v=spf1 a mx ~all", "note 60 TXT seen at "+from)
	zone(two, "zztwo.test", "@ 120 A "+from, "@ 14400 TXT \"v=spf1 ip4:"+from+"\" \" ~all\"")
	zone(elsewhere, "zzelse.test", "@ 14400 A "+other, "@ 14400 TXT v=spf1 a mx ~all")
	state := func() string {
		out := ""
		for _, q := range []string{"SELECT id,ip_address FROM accounts ORDER BY id", "SELECT id,CONCAT(content,' ',ttl) FROM dns_records ORDER BY id", "SELECT setting_key,setting_value FROM settings WHERE setting_key='server.ip'", "SELECT address,note FROM reserved_ips"} {
			rows, err := db.Query(q)
			if err != nil {
				t.Fatal(err)
			}
			for rows.Next() {
				var a, b string
				_ = rows.Scan(&a, &b)
				out += a + " " + b + "\n"
			}
			rows.Close()
		}
		return out
	}
	exec("INSERT INTO reserved_ips(address,note) VALUES (?,'kept')", from6)
	before := state()

	pairs := []IPPair{{from, to}, {from6, to6}}
	plan, err := LoadIPMovePlan(db, pairs, agent.sources)
	if err != nil {
		t.Fatal(err)
	}
	// 1 setting, 1 reservation, 3 accounts, 4 records of zzone.test (A, ns1, AAAA, SPF), 2 of zztwo.test.
	if len(plan.Changes) != 11 || plan.MaxTTL != 14400 || len(plan.Glue) != 1 || plan.Glue[0].Label != "ns1.zzone.test" {
		t.Fatalf("plan: %+v", plan)
	}
	if state() != before {
		t.Fatal("the preview changed something")
	}

	raw, _ := json.Marshal(pairs)
	move := exec("INSERT INTO ip_moves(pairs) VALUES (?)", raw)
	w := &Worker{Store: st}
	step := func(action, want string) string {
		t.Helper()
		job := exec("INSERT INTO jobs(type,status,payload) VALUES ('network.move','queued',?)", fmt.Sprintf(`{"moveId":%d,"action":%q}`, move, action))
		exec("UPDATE ip_moves SET status='running',step=?,job_id=? WHERE id=?", action, job, move)
		if err := w.processOne(); err != nil {
			t.Fatal(err)
		}
		if got := scalar("SELECT status FROM ip_moves WHERE id=?", move); got != want {
			t.Fatalf("%s: %s, want %s: %s", action, got, want, scalar("SELECT COALESCE(message,'') FROM ip_moves WHERE id=?", move))
		}
		return scalar("SELECT COALESCE(message,'') FROM ip_moves WHERE id=?", move)
	}

	step("ttl", "open")
	if scalar("SELECT COUNT(*) FROM dns_records WHERE ttl=300") != "5" || scalar("SELECT COUNT(*) FROM dns_records WHERE ttl=120") != "1" {
		t.Errorf("TTLs:\n%s", state())
	}

	// The second zone is refused: its records go back, the first zone stays changed, the step says so.
	agent.broken = "zztwo.test"
	message := step("apply", "failed")
	if !strings.Contains(message, "zztwo.test") || !strings.Contains(message, "named-checkzone") || !strings.Contains(message, "9 changes") {
		t.Errorf("message: %s", message)
	}
	if scalar("SELECT r.content FROM dns_records r JOIN dns_zones z ON z.id=r.zone_id WHERE z.domain='zztwo.test' AND r.type='A'") != from ||
		scalar("SELECT COUNT(*) FROM ip_move_changes c JOIN dns_zones z ON z.id=c.zone_id WHERE z.domain='zztwo.test' AND c.kind='record'") != "0" {
		t.Error("the refused zone kept its change")
	}
	agent.broken = ""
	step("apply", "applied")
	if scalar("SELECT COUNT(*) FROM accounts WHERE ip_address=?", to) != "3" || scalar("SELECT ip_address FROM accounts WHERE id=?", elsewhere) != other {
		t.Errorf("accounts:\n%s", state())
	}
	if agent.layout["zzone"] != to || agent.layout["zztwo"] != to || len(agent.layout) != 2 || agent.files != to {
		t.Errorf("server: %v %s (account %d was never set up)", agent.layout, agent.files, failed)
	}
	if !strings.Contains(agent.zones["zzone.test"], "@ 300 A "+to+"\nns1 300 A "+to+"\nshop 600 A "+other+"\n@ 300 AAAA "+to6+"\n@ 300 TXT v=spf1 ip4:"+to+" ip4:"+from+" a mx ~all\nnote 60 TXT seen at "+from) {
		t.Errorf("zone:\n%s", agent.zones["zzone.test"])
	}
	if !strings.Contains(agent.zones["zztwo.test"], `"v=spf1 ip4:`+to+` ip4:`+from+` ~all"`) {
		t.Errorf("zone:\n%s", agent.zones["zztwo.test"])
	}
	if _, touched := agent.zones["zzelse.test"]; touched {
		t.Error("a zone that points elsewhere was written")
	}

	// Undo: everything as before, except a record somebody changed since.
	exec("UPDATE dns_records SET content=? WHERE name='ns1'", other)
	message = step("undo", "undone")
	if !strings.Contains(message, "zzone.test ns1 A") {
		t.Errorf("undo message: %s", message)
	}
	want := strings.Replace(before, from+" 14400\n", "X", 2)
	if got := state(); strings.Count(got, other+" 14400") != 2 || strings.Contains(got, to) || strings.Count(want, "X") != 2 {
		t.Errorf("after the undo:\n%s\nbefore:\n%s", got, before)
	}
	exec("UPDATE dns_records SET content=? WHERE name='ns1'", from)
	if state() != before || agent.layout["zzone"] != from || agent.files != from {
		t.Errorf("after the undo:\n%s\nbefore:\n%s", state(), before)
	}

	// Again, to the end: mail leaves from the new address, so SPF loses the old one; TTLs go back.
	move = exec("INSERT INTO ip_moves(pairs) VALUES (?)", raw)
	step("ttl", "open")
	step("apply", "applied")
	agent.sources = []string{to}
	step("finish", "finished")
	if got := state(); strings.Contains(got, " "+from) && !strings.Contains(got, "seen at "+from) || strings.Contains(got, "ip4:"+from) || strings.Contains(got, " 300\n") {
		t.Errorf("finished:\n%s", got)
	}
	if plan, err := LoadIPMovePlan(db, pairs, agent.sources); err != nil || len(plan.Changes) != 0 {
		t.Errorf("left: %+v %v", plan, err)
	}

	// A step that was cut off does not stay "running".
	exec("UPDATE ip_moves SET status='running',job_id=0 WHERE id=?", move)
	w.releaseIPMoves()
	if scalar("SELECT status FROM ip_moves WHERE id=?", move) != "failed" {
		t.Error("an interrupted step stays running")
	}
}

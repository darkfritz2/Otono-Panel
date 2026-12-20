package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// TestIPAddressesLive checks the refusals around reserved addresses and the steps of a move. It
// needs an empty scratch database whose name starts with zz.
func TestIPAddressesLive(t *testing.T) {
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
	exec := func(q string, args ...any) int64 {
		t.Helper()
		res, err := st.DB.Exec(q, args...)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	const from, to, kept = "192.0.2.1", "198.51.100.1", "203.0.113.9"
	var mu sync.Mutex
	onCard := []string{from}
	actions := []string{}
	exec("UPDATE nodes SET is_local=1,endpoint=?", fakeAgent(t, func(op string, p map[string]any) (map[string]any, error) {
		mu.Lock()
		defer mu.Unlock()
		if op != "network.move" {
			return map[string]any{}, nil
		}
		action, _ := p["action"].(string)
		if action != "status" {
			actions = append(actions, action)
			return map[string]any{"removed": []any{from}}, nil
		}
		cards := []any{}
		for _, ip := range onCard {
			cards = append(cards, map[string]any{"address": ip, "interface": "eth0", "saved": true})
		}
		return map[string]any{"cards": cards, "sources": []any{to}, "mentions": []any{}}, nil
	}))
	cards := func(list ...string) { mu.Lock(); onCard = list; mu.Unlock() }
	_ = st.SetSetting("server.ip", from)
	owner := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzone','zzone@example.invalid','x','account','active')")
	accountID := exec(`INSERT INTO accounts(user_id,package_id,node_id,feature_list_id,domain,username,home_dir,status,ip_address)
		VALUES (?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),(SELECT MIN(id) FROM feature_lists),'zzone.test','zzone','/home/zzone','active',?)`, owner, kept)
	s := &Server{Store: st}
	admin := store.User{ID: 1, Username: "admin", Role: "admin"}
	token, local := false, "198.51.100.1:2087"
	call := func(user store.User, handler http.HandlerFunc, method string, id int64, body any, want int, text string) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "/", strings.NewReader(string(raw)))
		r.SetPathValue("id", security.Itoa(id))
		addr, _ := net.ResolveTCPAddr("tcp", local)
		ctx := context.WithValue(context.WithValue(r.Context(), userKey, user), http.LocalAddrContextKey, net.Addr(addr))
		if !token {
			ctx = context.WithValue(ctx, sessionKey, &session{User: user})
		}
		w := httptest.NewRecorder()
		handler(w, r.WithContext(ctx))
		if w.Code != want || !strings.Contains(w.Body.String(), text) {
			t.Fatalf("%s %v: %d %s, want %d %q", method, body, w.Code, w.Body, want, text)
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	type m = map[string]any
	reserve := func(ip string, on bool, want int, text string) {
		t.Helper()
		call(admin, s.serverAddresses, "PUT", 0, m{"address": ip, "reserved": on, "note": "for <b>mail</b>"}, want, text)
	}

	// Reserved addresses.
	for _, h := range []http.HandlerFunc{s.serverAddresses, s.getIPMove, s.createIPMove, s.stepIPMove} {
		call(store.User{ID: owner, Username: "zzone", Role: "account"}, h, "GET", 1, nil, 403, "")
	}
	reserve(from, true, 409, "main address")
	reserve("300.1.1.1", true, 400, "IPv4 or IPv6")
	reserve(kept, true, 200, "")
	call(admin, s.serverAddresses, "GET", 0, nil, 200, `"accounts":["zzone.test"]`)
	call(admin, s.serverAddress, "PUT", 0, m{"serverIp": kept}, 409, "is reserved")
	call(admin, s.serverAddress, "GET", 0, nil, 200, `"reserved":["`+kept+`"]`)
	call(admin, s.accountAction, "POST", accountID, m{"action": "change_ip", "ipAddress": kept}, 409, "is reserved")
	call(admin, s.bulkAccounts, "POST", 0, m{"action": "change_ip", "ipAddress": kept, "ids": []int64{accountID}}, 409, "is reserved")
	resellerUser := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzres','zzres@example.invalid','x','reseller','active')")
	resellerID := exec("INSERT INTO resellers(user_id,company,status,privileges) VALUES (?,'zz','active','[]')", resellerUser)
	call(admin, s.addResellerIP, "POST", resellerID, m{"ipAddress": kept}, 409, "is reserved")
	exec("INSERT INTO reseller_ips(reseller_id,ip_address) VALUES (?,?),(?,'203.0.113.10')", resellerID, kept, resellerID)
	if r, err := s.resellerByUser(resellerUser); err != nil || len(r.IPs) != 1 || r.IPs[0] != "203.0.113.10" {
		t.Errorf("the reseller is offered %v %v", r.IPs, err)
	}

	// The pairs.
	create := func(from, to string, want int, text string) int64 {
		t.Helper()
		id, _ := call(admin, s.createIPMove, "POST", 0, m{"pairs": []m{{"from": from, "to": to}}}, want, text)["id"].(float64)
		return int64(id)
	}
	create(from, kept, 409, "is reserved")
	reserve(kept, false, 200, "")
	create(from, kept, 409, "already used by")
	create(from, "203.0.113.10", 409, "the reseller zzres")
	create("192.0.2.77", to, 400, "check the old address")
	id := create(from, to, 201, "")
	create(from, to, 409, "open already")

	// The steps.
	step := func(action string, want int, text string) {
		t.Helper()
		call(admin, s.stepIPMove, "POST", id, m{"action": action}, want, text)
	}
	status := func(v string) { t.Helper(); exec("UPDATE ip_moves SET status=? WHERE id=?", v, id) }
	token = true
	step("apply", 403, "Sign in")
	token = false
	step("reboot", 400, "Unknown step")
	step("remove", 409, "not possible now")
	step("apply", 409, "not_on_server")
	step("add", 200, "")
	cards(from, to)
	step("apply", 200, "jobId")
	step("undo", 409, "not possible now") // it runs
	call(admin, s.getIPMove, "GET", 0, nil, 200, `"status":"running"`)
	exec("DELETE FROM jobs")
	status("failed") // apply stopped half way
	step("finish", 409, "not possible now")
	exec("UPDATE ip_moves SET step='finish' WHERE id=?", id)
	step("finish", 200, "jobId")
	exec("DELETE FROM jobs")
	status("applied")

	local = from + ":2087"
	step("remove", 409, "You are using the panel over "+from)
	local = "127.0.0.1:2087"
	step("remove", 409, "tunnel or a proxy")
	local = "[::ffff:198.51.100.1]:2087"
	step("remove", 409, "still uses "+from) // server.ip was not moved: no worker ran
	_ = st.SetSetting("server.ip", to)
	job := exec("INSERT INTO jobs(type,status,payload) VALUES ('mail.senderips','queued','{}')")
	step("remove", 409, "still running")
	exec("DELETE FROM jobs WHERE id=?", job)
	mu.Lock()
	if strings.Join(actions, " ") != "add" {
		t.Errorf("a refused removal reached the agent: %v", actions)
	}
	mu.Unlock()
	step("remove", 200, "")
	exec("INSERT INTO server_ips(address,interface,label) VALUES (?,'eth0',''),('192.0.2.11/32','eth0','')", from+"/32")
	step("confirm", 200, "")
	var left string
	if err := st.DB.QueryRow("SELECT GROUP_CONCAT(address) FROM server_ips").Scan(&left); err != nil || left != "192.0.2.11/32" {
		t.Errorf("server_ips: %s %v", left, err)
	}
	cards(to)
	step("remove", 409, "not on a network card")
	exec("INSERT INTO ip_move_changes(move_id,kind,ref,old_value,new_value) VALUES (?,'setting','server.ip','x','y')", id)
	step("undo", 409, "not_on_server") // the records would lead to an address the server lost
}

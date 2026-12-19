package api

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"otonopanel/v3/internal/autossl"
	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
	"otonopanel/v3/internal/worker"
)

// TestDNSCertsLive runs the zone template, the TTL change, the certificate requests and the ACME
// authorities against a database, with a stand-in for the agent. It needs an empty scratch
// database (store.Open migrates it), never the panel's own:
// OTONO_TEST_DSN=user:pass@unix(/var/lib/mysql/mysql.sock)/zz_dnscerts?parseTime=true
func TestDNSCertsLive(t *testing.T) {
	dsn := os.Getenv("OTONO_TEST_DSN")
	if dsn == "" {
		t.Skip("OTONO_TEST_DSN not set")
	}
	// The test rewrites nodes and jobs: only ever a throwaway database.
	if _, name, _ := strings.Cut(dsn, ")/"); !strings.HasPrefix(name, "zz") {
		t.Fatal("OTONO_TEST_DSN must name a database that starts with zz")
	}
	password := security.RandomToken(24)
	st, err := store.Open(config.Config{DSN: dsn, AdminPassword: password})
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

	// The agent: makes keys, remembers the calls.
	var mu sync.Mutex
	keys := map[string]*ecdsa.PrivateKey{}
	calls := []map[string]any{}
	endpoint := fakeAgent(t, func(op string, p map[string]any) (map[string]any, error) {
		mu.Lock()
		defer mu.Unlock()
		p["op"] = op
		calls = append(calls, p)
		switch op {
		case "ssl.csr.create":
			key := testKey(t)
			der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{p["domain"].(string)}}, key)
			name := fmt.Sprintf("%s_%032x", p["domain"], len(keys))
			keys[name] = key
			return map[string]any{"key": name, "csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))}, err
		case "ssl.acme.check":
			if strings.Contains(p["server"].(string), "internal") {
				return nil, fmt.Errorf("not a public address")
			}
		}
		return map[string]any{"issuer": "Test", "certificatePath": "/x.crt", "notAfter": time.Now().AddDate(0, 3, 0).UTC().Format(time.RFC3339)}, nil
	})
	lastCall := func(op string) map[string]any {
		mu.Lock()
		defer mu.Unlock()
		for i := len(calls) - 1; i >= 0; i-- {
			if calls[i]["op"] == op {
				return calls[i]
			}
		}
		return nil
	}
	exec("UPDATE nodes SET endpoint=?", endpoint)

	account := func(name, role string, reseller any) (user store.User, id int64) {
		user.Username, user.Role = name, role
		user.ID = exec("INSERT INTO users(username,email,password_hash,role,status) VALUES (?,?,'x',?,'active')", name, name+"@example.invalid", role)
		if role == "reseller" {
			return user, exec(`INSERT INTO resellers(user_id,company,status,nameserver1,nameserver2,privileges) VALUES (?,'zz','active','ns1.zzres.test','ns2.zzres.test','["manage_dns","manage_ssl"]')`, user.ID)
		}
		id = exec(`INSERT INTO accounts(user_id,package_id,node_id,feature_list_id,reseller_id,domain,username,home_dir,status,ip_address)
			VALUES (?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),(SELECT MIN(id) FROM feature_lists),?,?,?,?,'active','192.0.2.7')`, user.ID, reseller, name+".test", name, "/home/"+name)
		exec("INSERT INTO sites(account_id,node_id,domain,document_root,status) VALUES (?,(SELECT MIN(id) FROM nodes),?,?,'active')", id, name+".test", "/home/"+name+"/public_html")
		return user, id
	}
	admin := store.User{ID: 1, Username: "admin", Role: "admin"}
	reseller, resellerID := account("zzres", "reseller", nil)
	one, oneID := account("zzone", "account", resellerID)
	_, twoID := account("zztwo", "account", nil)
	s := &Server{Store: st}
	zone := func(accountID int64, domain string) int64 {
		id := exec("INSERT INTO dns_zones(account_id,node_id,domain,primary_ns,admin_email,serial,status) VALUES (?,(SELECT MIN(id) FROM nodes),?,?,?,1,'active')", accountID, domain, "ns1."+domain, "hostmaster@"+domain)
		exec("INSERT INTO dns_records(zone_id,name,type,content,ttl,priority) VALUES (?,'@','NS','ns1.other.net',3600,0),(?,'@','A','198.51.100.9',3600,0),(?,'@','MX','mx.other.net',7200,10)", id, id, id)
		return id
	}
	zoneOne, zoneTwo := zone(oneID, "zzone.test"), zone(twoID, "zztwo.test")

	query := "?accountId=" + security.Itoa(oneID)
	call := func(user store.User, handler http.HandlerFunc, method string, id int64, body any, want int) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(method, "/"+query, strings.NewReader(string(raw)))
		r.SetPathValue("id", security.Itoa(id))
		w := httptest.NewRecorder()
		handler(w, r.WithContext(context.WithValue(r.Context(), userKey, user)))
		if w.Code != want {
			t.Fatalf("%s %v: %d %s", method, body, w.Code, w.Body)
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		out["raw"] = w.Body.String()
		return out
	}

	// Zone template: only administrators; saved, used by new zones, applied without overwriting.
	template := append([]zoneRecord{}, standardZoneTemplate...)
	template = append(template, zoneRecord{Name: "shop", Type: "A", Content: "{ip}", TTL: 600})
	call(one, s.saveZoneTemplate, "PUT", 0, map[string]any{"records": template}, 403)
	call(reseller, s.applyZoneTemplate, "POST", 0, map[string]any{"all": true}, 403)
	call(admin, s.saveZoneTemplate, "PUT", 0, map[string]any{"records": template[1:]}, 400)
	call(admin, s.saveZoneTemplate, "PUT", 0, map[string]any{"records": template}, 200)
	if got := s.newZoneRecords("new.test", "192.0.2.1", []string{"ns1.host.net"}); got[len(got)-1] != (zoneRecord{Name: "shop", Type: "A", Content: "192.0.2.1", TTL: 600}) {
		t.Errorf("new zone: %v", got)
	}
	before := scalar("SELECT GROUP_CONCAT(name,type,content,ttl ORDER BY id) FROM dns_records WHERE zone_id=?", zoneOne)
	preview := call(admin, s.applyZoneTemplate, "POST", 0, map[string]any{"zoneIds": []int64{zoneOne}}, 200)
	if scalar("SELECT serial FROM dns_zones WHERE id=?", zoneOne) != "1" {
		t.Error("the preview changed the zone")
	}
	applied := call(admin, s.applyZoneTemplate, "POST", 0, map[string]any{"zoneIds": []int64{zoneOne}, "confirm": true}, 200)
	// www, mail, autoconfig, autodiscover, SPF and shop; not NS, A or MX.
	if preview["records"] != 6.0 || applied["records"] != 6.0 {
		t.Errorf("records %v %v", preview["records"], applied["records"])
	}
	if after := scalar("SELECT GROUP_CONCAT(name,type,content,ttl ORDER BY id) FROM dns_records WHERE zone_id=?", zoneOne); !strings.HasPrefix(after, before) {
		t.Errorf("existing records changed: %s", after)
	}
	if scalar("SELECT CONCAT(serial,status) FROM dns_zones WHERE id=?", zoneOne) != "2pending" || scalar("SELECT CONCAT(serial,status) FROM dns_zones WHERE id=?", zoneTwo) != "1active" {
		t.Error("serials")
	}
	if n := scalar("SELECT COUNT(*) FROM jobs WHERE type='dns.apply' AND JSON_VALUE(payload,'$.zoneId')=?", zoneOne); n != "1" {
		t.Errorf("%s dns.apply jobs", n)
	}
	if again := call(admin, s.applyZoneTemplate, "POST", 0, map[string]any{"all": true, "zoneIds": nil}, 200); again["records"] != 6.0 { // only the other zone
		t.Errorf("again: %v", again)
	}
	call(admin, s.resetZoneTemplate, "DELETE", 0, nil, 200)
	if got := call(admin, s.getZoneTemplate, "GET", 0, nil, 200); got["standard"] != true {
		t.Error("reset")
	}

	// TTL: each caller reaches only its own zones.
	for _, u := range []store.User{one, reseller} {
		if items := call(u, s.listZoneTTLs, "GET", 0, nil, 200)["items"].([]any); len(items) != 1 || items[0].(map[string]any)["domain"] != "zzone.test" {
			t.Errorf("%s sees %v", u.Role, items)
		}
		call(u, s.changeZoneTTLs, "POST", 0, map[string]any{"zoneIds": []int64{zoneOne, zoneTwo}, "ttl": 300, "confirm": true}, 404)
	}
	call(one, s.changeZoneTTLs, "POST", 0, map[string]any{"all": true, "ttl": 5}, 400)
	if got := call(one, s.changeZoneTTLs, "POST", 0, map[string]any{"all": true, "ttl": 300, "types": []string{"A"}}, 200); got["records"] != 3.0 || got["oldTtl"] != 14400.0 {
		t.Errorf("preview %v", got["raw"])
	}
	call(reseller, s.changeZoneTTLs, "POST", 0, map[string]any{"all": true, "ttl": 300, "types": []string{"A"}, "confirm": true}, 200)
	if got := scalar("SELECT CONCAT(SUM(ttl=300),'/',COUNT(*)) FROM dns_records WHERE zone_id=?", zoneOne); got != "3/9" {
		t.Errorf("TTL changed on %s", got)
	}
	if scalar("SELECT MIN(ttl) FROM dns_records WHERE zone_id=?", zoneTwo) != "3600" || scalar("SELECT serial FROM dns_zones WHERE id=?", zoneOne) != "3" {
		t.Error("TTL: another zone changed, or the serial did not")
	}

	// ACME authorities: the old single one moves with its key sealed.
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("ab", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := security.LoadTOTPKey(keyFile); err != nil {
		t.Fatal(err)
	}
	exec("UPDATE ssl_settings SET acme_directory='https://old.example.net/d',eab_kid='kid',eab_hmac='plain-value' WHERE id=1")
	if ca, err := st.DefaultACMEAuthority(); err != nil || ca.EABHmac != "plain-value" {
		t.Error("before the move:", ca, err)
	}
	// Not moved yet (the move failed): reading the settings and saving them back keeps it.
	read := call(admin, s.getAutoSSL, "GET", 0, nil, 200)
	if read["authorityId"] != -1.0 || read["legacyDirectory"] != "https://old.example.net/d" || strings.Contains(read["raw"].(string), "plain-value") {
		t.Errorf("settings before the move: %v", read["raw"])
	}
	call(admin, s.saveAutoSSL, "PATCH", 0, map[string]any{"enabled": true, "renewDays": 30, "authorityId": read["authorityId"]}, 200)
	if ca, err := st.DefaultACMEAuthority(); err != nil || ca != (store.ACMEAuthority{Directory: "https://old.example.net/d", EABKid: "kid", EABHmac: "plain-value"}) {
		t.Error("saving the settings lost the authority:", ca, err)
	}
	for range 2 {
		if err := st.ConvertACMEAuthority(); err != nil {
			t.Fatal(err)
		}
	}
	if got := scalar("SELECT CONCAT(COUNT(*),'|',MAX(eab_hmac LIKE 'enc:v1:%'),'|',(SELECT CONCAT(acme_directory,eab_kid,eab_hmac) FROM ssl_settings WHERE id=1)) FROM acme_authorities"); got != "1|1|" {
		t.Errorf("after the move: %s", got)
	}
	if ca, err := st.DefaultACMEAuthority(); err != nil || ca != (store.ACMEAuthority{Directory: "https://old.example.net/d", EABKid: "kid", EABHmac: "plain-value"}) {
		t.Error("after the move:", ca, err)
	}
	ca := map[string]any{"name": "Second", "directory": "https://internal.example.net/d", "eabKid": "k2", "eabHmac": "secret+2"}
	call(one, s.saveACMEAuthority, "POST", 0, ca, 403)
	call(admin, s.saveACMEAuthority, "POST", 0, ca, 400)
	ca["directory"] = "https://ca.example.net/d"
	second := int64(call(admin, s.saveACMEAuthority, "POST", 0, ca, 200)["id"].(float64))
	call(admin, s.saveACMEAuthority, "POST", 0, ca, 409)
	delete(ca, "eabHmac")
	ca["name"] = "Renamed"
	call(admin, s.saveACMEAuthority, "PATCH", second, ca, 200) // the key stays
	if got, err := st.ACMEAuthority(second); err != nil || got.EABHmac != "secret-2" {
		t.Error(got, err)
	}
	ca["directory"] = "https://elsewhere.example.net/d"
	call(admin, s.saveACMEAuthority, "PATCH", second, ca, 400) // not for another address
	if raw := call(admin, s.listACMEAuthorities, "GET", 0, nil, 200)["raw"].(string); strings.Contains(raw, "secret") || strings.Contains(raw, "enc:v1") || !strings.Contains(raw, `"eabHmacSet":true`) {
		t.Errorf("list: %s", raw)
	}
	auto := map[string]any{"enabled": true, "renewDays": 30, "authorityId": 999}
	call(admin, s.saveAutoSSL, "PATCH", 0, auto, 400)
	auto["authorityId"] = 0
	call(admin, s.saveAutoSSL, "PATCH", 0, auto, 200)
	delete(auto, "authorityId")
	call(admin, s.saveAutoSSL, "PATCH", 0, auto, 200)

	// Per certificate: chosen by an administrator, kept by later ones, also AutoSSL's.
	authority := func() string {
		return scalar("SELECT COALESCE(CAST(authority_id AS CHAR),'default') FROM certificates WHERE account_id=? ORDER BY id DESC LIMIT 1", oneID)
	}
	finish := func() { exec("UPDATE certificates SET status='failed' WHERE status='pending'") }
	issue := map[string]any{"accountId": oneID}
	call(one, s.issueCertificate, "POST", 0, map[string]any{"authorityId": second}, 403)
	call(one, s.issueCertificate, "POST", 0, issue, 202)
	if got := authority(); got != "default" {
		t.Error("first:", got)
	}
	finish()
	for _, step := range []struct {
		choice any
		want   string
	}{{second, fmt.Sprint(second)}, {nil, fmt.Sprint(second)}, {0, "0"}, {nil, "0"}, {-1, "default"}, {nil, "default"}, {second, fmt.Sprint(second)}} {
		issue["authorityId"] = step.choice
		call(admin, s.issueCertificate, "POST", 0, issue, 202)
		if got := authority(); got != step.want {
			t.Errorf("chose %v: %s, want %s", step.choice, got, step.want)
		}
		finish()
	}
	if n, message, err := autossl.QueueIssues(db); err != nil || n != 2 || message != "" || authority() != fmt.Sprint(second) {
		t.Error("AutoSSL:", n, message, err, authority())
	}

	// Certificate requests.
	made := call(one, s.createCertificateRequest, "POST", 0, map[string]any{"accountId": twoID, "domain": "zzone.test", "names": []string{"www.zzone.test"}, "keyType": "ecdsa"}, 201)
	call(one, s.createCertificateRequest, "POST", 0, map[string]any{"domain": "zztwo.test", "keyType": "ecdsa"}, 400)
	call(one, s.createCertificateRequest, "POST", 0, map[string]any{"domain": "zzone.test", "names": []string{"zztwo.test"}, "keyType": "ecdsa"}, 400)
	requestID := int64(made["id"].(float64))
	keyName := scalar("SELECT key_name FROM certificate_requests WHERE id=?", requestID)
	if raw := call(one, s.listCertificateRequests, "GET", 0, nil, 200)["raw"].(string); strings.Contains(raw, keyName) || !strings.Contains(raw, "CERTIFICATE REQUEST") {
		t.Errorf("list: %s", raw)
	}
	other := call(admin, s.createCertificateRequest, "POST", 0, map[string]any{"accountId": twoID, "domain": "zztwo.test", "keyType": "rsa2048"}, 201)
	otherID := int64(other["id"].(float64))
	call(one, s.deleteCertificateRequest, "DELETE", otherID, nil, 404)
	// A reseller: its customer's requests, never another account's, with or without an account named.
	if items := call(reseller, s.listCertificateRequests, "GET", 0, nil, 200)["items"].([]any); len(items) != 1 {
		t.Errorf("the reseller sees %v", items)
	}
	call(reseller, s.deleteCertificateRequest, "DELETE", otherID, nil, 404)
	for other, want := range map[string]int{"": 400, "?accountId=" + security.Itoa(twoID): 404} {
		own := query
		query = other
		for _, c := range []struct {
			handler http.HandlerFunc
			method  string
			id      int64
		}{{s.listCertificateRequests, "GET", 0}, {s.createCertificateRequest, "POST", 0}, {s.installRequestedCertificate, "POST", otherID}, {s.deleteCertificateRequest, "DELETE", otherID}} {
			call(reseller, c.handler, c.method, c.id, map[string]any{"accountId": twoID, "domain": "zztwo.test", "keyType": "ecdsa"}, want)
		}
		query = own
	}
	self := (*testCA)(nil).sign(t, keys[keyName], "zzone.test", []string{"zzone.test", "zztwo.test"}, time.Now().Add(-time.Hour), time.Now().AddDate(0, 3, 0))
	certificate := map[string]any{"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: self.Raw}))}
	call(one, s.installRequestedCertificate, "POST", otherID, certificate, 404)
	call(admin, s.installRequestedCertificate, "POST", otherID, certificate, 400) // the other request's key
	got := call(one, s.installRequestedCertificate, "POST", requestID, certificate, 202)
	if fmt.Sprint(got["domains"]) != "[zzone.test]" || len(got["warnings"].([]any)) != 2 { // never the other account's site
		t.Errorf("install: %s", got["raw"])
	}

	// The worker: the authority of the row with its opened key, and the request's key by name.
	exec("DELETE FROM jobs WHERE type NOT IN ('ssl.issue','ssl.install')")
	exec("DELETE FROM jobs WHERE type='ssl.issue' AND JSON_VALUE(payload,'$.certificateId') NOT IN (SELECT id FROM certificates WHERE status='pending')")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := &worker.Worker{Store: st}
	w.Start(ctx)
	for deadline := time.Now().Add(90 * time.Second); scalar("SELECT COUNT(*) FROM jobs WHERE type LIKE 'ssl.%' AND status IN ('queued','running')") != "0"; time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			t.Fatal("the jobs did not end")
		}
	}
	if p := lastCall("ssl.install"); p == nil || p["requestKey"] != keyName || p["privateKey"] != "" || p["domain"] != "zzone.test" {
		t.Errorf("ssl.install: %v", p)
	}
	if got := scalar("SELECT CONCAT((SELECT COUNT(*) FROM certificate_requests WHERE installed_at IS NOT NULL),status,error) FROM certificates WHERE kind='imported' AND account_id=?", oneID); got != "1active" {
		t.Errorf("after the install: %s", got)
	}
	mu.Lock()
	chosen, standard := 0, 0
	for _, p := range calls {
		if p["op"] != "ssl.issue" {
			continue
		}
		if p["domain"] == "zzone.test" && p["server"] == "https://ca.example.net/d" && p["eabHmac"] == "secret-2" && p["authorityChosen"] == true {
			chosen++
		}
		if p["domain"] == "zztwo.test" && p["server"] == "" && p["authorityChosen"] == false {
			standard++
		}
	}
	mu.Unlock()
	if chosen != 1 || standard != 1 {
		t.Errorf("ssl.issue: %d with the chosen authority, %d with the default", chosen, standard)
	}
	if n := scalar("SELECT COUNT(*) FROM jobs WHERE payload LIKE '%secret-2%' OR payload LIKE CONCAT('%',?,'%')", keyName); n != "0" {
		t.Error("a secret is in a job")
	}

	call(one, s.deleteCertificateRequest, "DELETE", requestID, nil, 200)
	if p := lastCall("ssl.csr.delete"); p == nil || p["key"] != keyName {
		t.Errorf("ssl.csr.delete: %v", p)
	}
	auto["authorityId"] = second
	call(admin, s.saveAutoSSL, "PATCH", 0, auto, 200)
	call(admin, s.deleteACMEAuthority, "DELETE", second, nil, 409)
	auto["authorityId"] = 0
	call(admin, s.saveAutoSSL, "PATCH", 0, auto, 200)
	call(admin, s.deleteACMEAuthority, "DELETE", second, nil, 200)
	if scalar("SELECT COUNT(*) FROM certificates WHERE authority_id=?", second) != "0" {
		t.Error("certificates still name the deleted authority")
	}
}

// fakeAgent answers on a Unix socket as the agent does and returns its endpoint.
func fakeAgent(t *testing.T, answer func(op string, payload map[string]any) (map[string]any, error)) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "zz-agent") // t.TempDir may be too long for a socket
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "a.sock")
	l, err := net.Listen("unix", path)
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
				if req.Payload == nil {
					req.Payload = map[string]any{}
				}
				result, err := answer(req.Op, req.Payload)
				out := map[string]any{"ok": err == nil, "result": result}
				if err != nil {
					out["error"] = err.Error()
				}
				raw, _ := json.Marshal(out)
				_, _ = conn.Write(append(raw, '\n'))
			}()
		}
	}()
	return "unix://" + path
}

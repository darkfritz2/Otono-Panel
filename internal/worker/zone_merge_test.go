package worker

import (
	"os"
	"sort"
	"strings"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

func TestDNSKeySameSet(t *testing.T) {
	if dnsKey("MX", "Mail.Example.com.", 10) != "mail.example.com|10" || dnsKey("TXT", "V=x", 0) != "V=x" {
		t.Fatal("dnsKey")
	}
	if !sameSet([]string{"a", "b"}, []string{"b", "a"}) || sameSet([]string{"a", "a"}, []string{"a", "b"}) || sameSet(nil, nil) || sameSet([]string{"a"}, nil) {
		t.Fatal("sameSet")
	}
	if got := spfMoveIP("v=spf1 ip4:1.2.3.4 ip4:1.2.3.45 -ip4:1.2.3.4/32 ip4:1.2.3.4/24 ~all", "1.2.3.4", "9.9.9.9"); got != "v=spf1 ip4:9.9.9.9 ip4:1.2.3.45 -ip4:9.9.9.9 ip4:1.2.3.4/24 ~all" {
		t.Fatal("spfMoveIP:", got)
	}
	for typ, ok := range map[string][]string{"A": {"1.2.3.4"}, "AAAA": {"2001:db8::1"}, "MX": {"aspmx.l.google.com", "mail.example.com.", "@"}, "SRV": {"0 5 443 sip.example.com."}, "CAA": {`0 issue "letsencrypt.org"`}} {
		for _, c := range ok {
			if !store.DNSContentOK(typ, c) {
				t.Errorf("%s %q refused", typ, c)
			}
		}
	}
	for typ, bad := range map[string][]string{"A": {"foo$bar", "999.1.1.1", "::1"}, "AAAA": {"1.2.3.4"}, "CNAME": {"a b", "x;y", "a..b", "$ORIGIN"}, "SRV": {"0 5 x host"}, "CAA": {`0 issue "a" ; x`}} {
		for _, c := range bad {
			if store.DNSContentOK(typ, c) {
				t.Errorf("%s %q accepted", typ, c)
			}
		}
	}
}

// TestMergeCPanelZoneLive needs an empty scratch database (store.Open migrates it), never
// the panel's own: OTONO_TEST_DSN=user:pass@unix(/var/lib/mysql/mysql.sock)/otono_zztest
func TestMergeCPanelZoneLive(t *testing.T) {
	dsn := os.Getenv("OTONO_TEST_DSN")
	if dsn == "" {
		t.Skip("OTONO_TEST_DSN not set")
	}
	st, err := store.Open(config.Config{DSN: dsn, AdminPassword: os.Getenv("OTONO_ADMIN_PASSWORD")})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	db := st.DB
	mustExec := func(q string, args ...any) int64 {
		t.Helper()
		res, err := db.Exec(q, args...)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	const domain, here = "zz-merge.test", "10.0.0.2"
	_, _ = db.Exec("DELETE FROM accounts WHERE domain=?", domain)
	_, _ = db.Exec("DELETE FROM users WHERE username='zzmerge'")
	uid := mustExec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzmerge','zzmerge@example.invalid','x','account','active')")
	aid := mustExec(`INSERT INTO accounts(user_id,package_id,node_id,feature_list_id,domain,username,home_dir,status,ip_address)
		VALUES (?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),(SELECT MIN(id) FROM feature_lists),?,'zzmerge','/home/zzmerge','active',?)`, uid, domain, here)
	defer func() {
		_, _ = db.Exec("DELETE FROM accounts WHERE id=?", aid)
		_, _ = db.Exec("DELETE FROM users WHERE id=?", uid)
	}()
	zid := mustExec("INSERT INTO dns_zones(account_id,node_id,domain,primary_ns,admin_email,serial,status) VALUES (?,(SELECT MIN(id) FROM nodes),?,?,?,1,'active')", aid, domain, "ns1."+domain, "hostmaster@"+domain)
	for _, r := range [][4]any{{"@", "NS", "ns1." + domain, 0}, {"@", "NS", "ns2." + domain, 0}, {"ns1", "A", here, 0}, {"ns2", "A", here, 0}, {"@", "A", here, 0},
		{"www", "CNAME", domain, 0}, {"mail", "A", here, 0}, {"@", "MX", "mail." + domain, 10}, {"@", "TXT", "v=spf1 a mx ~all", 0}, {"ftp", "A", here, 0}, {"blog", "A", here, 0}} {
		mustExec("INSERT INTO dns_records(zone_id,name,type,content,ttl,priority) VALUES (?,?,?,?,3600,?)", zid, r[0], r[1], r[2], r[3])
	}
	rec := func(name, typ, content string, prio int) any {
		return map[string]any{"name": name, "type": typ, "content": content, "ttl": float64(3600), "priority": float64(prio)}
	}
	backup := []any{
		rec("@", "NS", "ns3.oldhost.example", 0),
		rec("@", "A", "10.0.0.1", 0),                   // the old server: moves here
		rec("www", "CNAME", domain, 0),                 // same as the panel's
		rec("mail", "A", "203.0.113.9", 0),             // the customer's own mail host
		rec("@", "MX", "aspmx.l.google.com", 1),        // external MX replaces the panel's
		rec("@", "MX", "alt1.aspmx.l.google.com", 5),   //
		rec("ftp", "CNAME", "files.example.net", 0),    // a CNAME replaces the panel's A
		rec("ns1", "A", "203.0.113.50", 0),             // a nameserver host stays the panel's
		rec("shop", "CNAME", "shops.myshopify.com", 0), // new name
		rec("old", "A", "10.0.0.1", 0),                 // the old server again
		rec("@", "MX", "aspmx.l.google.com", 1),        // a repeat: added once
		rec("blog", "A", "999.1.1.1", 0),               // invalid: the panel's blog stays
		rec("x", "CNAME", "a.example.net", 0),          // a CNAME next to an A: neither
		rec("x", "A", "198.51.100.1", 0),               //
		rec("@", "TXT", "v=spf1 ip4:10.0.0.1 ip4:10.0.0.15 +ip4:10.0.0.1/32 include:_spf.google.com ~all", 0),
		rec("@", "TXT", "google-site-verification=abc", 0),
		rec("cpanel", "A", "10.0.0.1", 0), // cPanel's own name: left out
	}
	w := &Worker{Store: st}
	notes := w.mergeCPanelZone(aid, domain, "10.0.0.1", backup)
	got := map[string][]string{}
	rows, err := db.Query("SELECT name,type,content,priority FROM dns_records WHERE zone_id=?", zid)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var n, ty, c string
		var p int
		_ = rows.Scan(&n, &ty, &c, &p)
		got[n+" "+ty] = append(got[n+" "+ty], dnsKey(ty, c, p))
	}
	rows.Close()
	want := map[string][]string{
		"@ NS":       {"ns1." + domain, "ns2." + domain},
		"@ A":        {here},
		"www CNAME":  {domain},
		"mail A":     {"203.0.113.9"},
		"@ MX":       {"alt1.aspmx.l.google.com|5", "aspmx.l.google.com|1"},
		"ftp CNAME":  {"files.example.net"},
		"ns1 A":      {here},
		"ns2 A":      {here},
		"shop CNAME": {"shops.myshopify.com"},
		"old A":      {here},
		"@ TXT":      {"google-site-verification=abc", "v=spf1 ip4:" + here + " ip4:10.0.0.15 +ip4:" + here + " include:_spf.google.com ~all"},
		"blog A":     {here},
	}
	for k := range got {
		sort.Strings(got[k])
	}
	for k, v := range want {
		if strings.Join(got[k], ",") != strings.Join(v, ",") {
			t.Errorf("%s: got %v, want %v", k, got[k], v)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected %s %v", k, got[k])
		}
	}
	joined := strings.Join(notes, "\n")
	for _, s := range []string{"replaced the panel's defaults for mail A, @ MX, ftp CNAME", "1 records at the zone's nameserver hosts", "1 records of cPanel's own services", "SPF of @", "3 records not accepted"} {
		if !strings.Contains(joined, s) {
			t.Errorf("notes lack %q:\n%s", s, joined)
		}
	}
}

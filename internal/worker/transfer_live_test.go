package worker

import (
	"os"
	"strings"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// TestTransferSwitchLive: a move changes the account's server, addresses and SPF, leaves name servers
// and other records alone, and switchBack restores every value. It needs an empty scratch database
// whose name starts with zz.
func TestTransferSwitchLive(t *testing.T) {
	dsn := os.Getenv("OTONO_TEST_DSN")
	if dsn == "" {
		t.Skip("OTONO_TEST_DSN not set")
	}
	if !strings.Contains(dsn, "/zz") {
		t.Fatal("OTONO_TEST_DSN must name a database that starts with zz")
	}
	st, err := store.Open(config.Config{DSN: dsn, AdminPassword: os.Getenv("OTONO_ADMIN_PASSWORD")})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	exec := func(query string, args ...any) int64 {
		t.Helper()
		res, err := st.DB.Exec(query, args...)
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	state := func() string {
		t.Helper()
		var out string
		if err := st.DB.QueryRow(`SELECT CONCAT_WS(' ',
			(SELECT GROUP_CONCAT(n.name,'/',a.ip_address,'/',s.engine) FROM accounts a JOIN nodes n ON n.id=a.node_id JOIN sites s ON s.account_id=a.id AND s.node_id=a.node_id WHERE a.username='zzmove'),
			(SELECT GROUP_CONCAT(r.name,'=',r.content ORDER BY r.id) FROM dns_records r),
			(SELECT GROUP_CONCAT(n.name) FROM dns_zones z JOIN nodes n ON n.id=z.node_id),
			(SELECT GROUP_CONCAT(b.type,'=',COALESCE(n.name,'-') ORDER BY b.id) FROM backups b LEFT JOIN nodes n ON n.id=b.node_id))`).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	exec("DELETE FROM dns_zones")
	exec("UPDATE nodes SET name='zz-one' WHERE is_local=1")
	var first int64
	_ = st.DB.QueryRow("SELECT id FROM nodes WHERE is_local=1").Scan(&first)
	second := exec("INSERT INTO nodes(name,hostname,role,endpoint,status) VALUES ('zz-two','two.example','all','unix:///nowhere','online')")
	if err := st.SetSetting("dns.nameservers", []string{"ns1.zzmove.test"}); err != nil {
		t.Fatal(err)
	}
	user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzmove','zzmove@outside.example','x','account','active')")
	account := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status,ip_address) SELECT ?,(SELECT MIN(id) FROM packages),?,'zzmove.test','zzmove','/home/zzmove','transferring','192.0.2.1'", user, first)
	exec("INSERT INTO sites(account_id,node_id,domain,document_root,engine,status) VALUES (?,?,'zzmove.test','/home/zzmove/public_html','openlitespeed','active')", account, first)
	zone := exec("INSERT INTO dns_zones(account_id,node_id,domain,primary_ns,admin_email,serial) VALUES (?,?,'zzmove.test','ns1.zzmove.test','a@zzmove.test',5)", account, first)
	for _, r := range [][3]string{{"@", "A", "192.0.2.1"}, {"ns1", "A", "192.0.2.1"}, {"shop", "A", "198.51.100.9"}, {"@", "TXT", "v=spf1 ip4:192.0.2.1 mx ~all"}} {
		exec("INSERT INTO dns_records(zone_id,name,type,content,ttl) VALUES (?,?,?,?,300)", zone, r[0], r[1], r[2])
	}
	exec("INSERT INTO backups(account_id,type,status,path) VALUES (?,'account','completed','/x'),(?,'home','completed','/y')", account, account)
	id := exec("INSERT INTO account_transfers(account_id,from_node,to_node,username,home_dir,from_ip,to_ip,engine) VALUES (?,?,?,'zzmove','/home/zzmove','192.0.2.1','203.0.113.2','apache')", account, first, second)

	w := &Worker{Store: st}
	before := state()
	for _, c := range []struct {
		dns  int
		want string
	}{
		{0, "zz-two/203.0.113.2/apache @=203.0.113.2,ns1=192.0.2.1,shop=198.51.100.9,@=v=spf1 ip4:203.0.113.2 mx ~all zz-one account=zz-one,home=zz-two"},
		{1, "zz-two/203.0.113.2/apache @=203.0.113.2,ns1=203.0.113.2,shop=198.51.100.9,@=v=spf1 ip4:203.0.113.2 mx ~all zz-two account=zz-one,home=zz-two"},
	} {
		exec("UPDATE account_transfers SET move_dns=? WHERE id=?", c.dns, id)
		tr, err := w.loadTransfer(id)
		if err != nil {
			t.Fatal(err)
		}
		tr.undo.Copies = []string{"/var/backups/otono/snapshots/zzmove/x"}
		if err := w.switchTransfer(tr); err != nil {
			t.Fatal(err)
		}
		if got := state(); got != c.want {
			t.Errorf("moved, zones along %d:\n got %s\nwant %s", c.dns, got, c.want)
		}
		// As after a restart: only what the row says.
		if tr, err = w.loadTransfer(id); err != nil || !tr.undo.Switched || len(tr.undo.Copies) != 1 {
			t.Fatalf("the way back was not saved (%v)", err)
		}
		if err := w.switchBack(tr); err != nil {
			t.Fatal(err)
		}
		// Which server holds a backup is now written down; before it was the account's.
		back := strings.ReplaceAll(strings.ReplaceAll(state(), "account=zz-one", "account=-"), "home=zz-one", "home=-")
		if back != before {
			t.Errorf("back again:\n got %s\nwant %s", back, before)
		}
	}
	// A zone that an earlier move left on a third server comes along, and goes back there.
	third := exec("INSERT INTO nodes(name,hostname,role,endpoint,status) VALUES ('zz-three','three.example','all','unix:///nowhere3','online')")
	exec("UPDATE dns_zones SET node_id=? WHERE id=?", third, zone)
	tr, err := w.loadTransfer(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.switchTransfer(tr); err != nil {
		t.Fatal(err)
	}
	where := func() (now, old string) {
		_ = st.DB.QueryRow("SELECT n.name FROM dns_zones z JOIN nodes n ON n.id=z.node_id WHERE z.id=?", zone).Scan(&now)
		_ = st.DB.QueryRow(oldZoneServerSQL, zone).Scan(&old)
		return now, old
	}
	if now, old := where(); now != "zz-two" || old != "unix:///nowhere3" {
		t.Errorf("the zone is on %s, also published to %q", now, old)
	}
	if err := w.switchBack(tr); err != nil {
		t.Fatal(err)
	}
	if now, _ := where(); now != "zz-three" {
		t.Errorf("the zone went back to %s", now)
	}
	exec("UPDATE dns_zones SET node_id=? WHERE id=?", first, zone)
	// Never the live account.
	tr, err = w.loadTransfer(id)
	if err != nil {
		t.Fatal(err)
	}
	if errs := w.removeCopy(tr, tr.from); len(errs) != 1 || !strings.Contains(errs[0], "lives on that server") {
		t.Errorf("removing the copy on the account's own server: %v", errs)
	}
	// What a failed move left elsewhere stops the end of the account until it is gone: that server is away here.
	exec("UPDATE account_transfers SET status='failed',undo_state='{\"target\":true}' WHERE id=?", id)
	if err := w.removeLeftovers(account, 0); err == nil {
		t.Error("the rest on the other server was forgotten")
	}
	if err := w.removeLeftovers(account, first); err != nil {
		t.Errorf("another server's rest was looked at: %v", err)
	}
	// Unless another account has the name there by now.
	other := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzother','zzother@outside.example','x','account','active')")
	namesake := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status,ip_address) SELECT ?,package_id,?,'zzother.test','zzother','/home/zzmove','active','203.0.113.2' FROM accounts WHERE id=?", other, second, account)
	if err := w.removeLeftovers(account, 0); err != nil {
		t.Errorf("the end of the account is blocked for good: %v", err)
	}
	exec("DELETE FROM accounts WHERE id=?", namesake)
	exec("UPDATE account_transfers SET status='running',undo_state=NULL WHERE id=?", id)
	// Between servers with NGINX and Apache a site keeps the engine chosen for it.
	exec("UPDATE nodes SET web_stack='nginx_apache' WHERE id=?", second)
	exec("UPDATE sites SET engine='nginx' WHERE account_id=?", account)
	if tr, err = w.loadTransfer(id); err != nil {
		t.Fatal(err)
	}
	if err := w.switchTransfer(tr); err != nil {
		t.Fatal(err)
	}
	if got := state(); !strings.Contains(got, "/nginx ") {
		t.Errorf("the engine was not kept: %s", got)
	}
	if err := w.switchBack(tr); err != nil {
		t.Fatal(err)
	}
	// A move whose job is gone goes back; one that has just begun does not.
	exec("UPDATE jobs SET status='completed'")
	w.releaseTransfers()
	var queued int
	count := "SELECT COUNT(*) FROM jobs WHERE type='account.transfer.undo' AND JSON_VALUE(payload,'$.transferId')=" + security.Itoa(id)
	if _ = st.DB.QueryRow(count).Scan(&queued); queued != 0 {
		t.Error("a move that has just begun was turned back")
	}
	exec("UPDATE account_transfers SET created_at=UTC_TIMESTAMP(3) - INTERVAL 1 HOUR WHERE id=?", id)
	w.releaseTransfers()
	w.releaseTransfers()
	if _ = st.DB.QueryRow(count).Scan(&queued); queued != 1 {
		t.Errorf("%d ways back queued, want 1", queued)
	}
}

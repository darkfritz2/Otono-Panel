package worker

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// TestNodeRoutingLive: with an account on a second server, the jobs that used to go to the
// panel's own server go to the account's, and each server deletes its own old backups. It
// needs an empty scratch database whose name starts with zz (see TestMergeCPanelZoneLive).
func TestNodeRoutingLive(t *testing.T) {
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

	// Two stand-in agents that keep what they were asked.
	var mu sync.Mutex
	calls := map[string][]string{}
	results := map[string]map[string]any{} // what a server answers to an op, by "server op"
	agent := func(name string) string {
		socket := filepath.Join(t.TempDir(), "a.sock")
		listener, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				line, _ := bufio.NewReader(conn).ReadBytes('\n')
				var req struct {
					Op      string         `json:"op"`
					Payload map[string]any `json:"payload"`
				}
				_ = json.Unmarshal(line, &req)
				payload, _ := json.Marshal(req.Payload)
				mu.Lock()
				calls[name] = append(calls[name], req.Op+" "+string(payload))
				result := results[name+" "+req.Op]
				mu.Unlock()
				if result == nil {
					removed, _ := req.Payload["paths"].([]any)
					result = map[string]any{"removed": removed}
				}
				answer, _ := json.Marshal(map[string]any{"ok": true, "result": result})
				_, _ = conn.Write(append(answer, '\n'))
				conn.Close()
			}
		}()
		return "unix://" + socket
	}
	// took: how often a server got an op that names text; it forgets all calls of both.
	took := func(op, text string) (own, other int) {
		mu.Lock()
		defer mu.Unlock()
		count := func(name string) (n int) {
			for _, c := range calls[name] {
				if strings.HasPrefix(c, op+" ") && strings.Contains(c, text) {
					n++
				}
			}
			return n
		}
		own, other = count("own"), count("other")
		calls = map[string][]string{}
		return own, other
	}
	exec("UPDATE nodes SET endpoint=? WHERE is_local=1", agent("own"))
	second := exec("INSERT INTO nodes(name,hostname,role,endpoint,status) VALUES ('zz-two','two.example','all',?,'online')", agent("other"))
	user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzroute','zzroute@outside.example','x','account','active')")
	accountID := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT ?,(SELECT MIN(id) FROM packages),?,'zzroute.test','zzroute','/home/zzroute','active'", user, second)
	exec("INSERT INTO mail_domains(account_id,domain) VALUES (?,'zzroute.test')", accountID)

	w := &Worker{Store: st}
	run := func(kind, payload string) {
		t.Helper()
		id := exec("INSERT INTO jobs(type,status,payload) VALUES (?,'queued',?)", kind, payload)
		if err := w.processOne(); err != nil {
			t.Fatal(err)
		}
		var status, note string
		if err := st.DB.QueryRow("SELECT status,COALESCE(error,'') FROM jobs WHERE id=?", id).Scan(&status, &note); err != nil || status != "completed" {
			t.Fatalf("%s: %s %s (%v)", kind, status, note, err)
		}
	}
	there := func(what, op, text string) {
		t.Helper()
		if own, other := took(op, text); own != 0 || other != 1 {
			t.Errorf("%s: %d calls on the panel's server, %d on the account's, want 0 and 1", what, own, other)
		}
	}

	// The rows are gone when these jobs run: the account and the mail domain still name the server.
	run("ftp.delete", `{"username":"zzroute_ftp","nodeId":`+security.Itoa(second)+`}`)
	there("FTP login removed", "ftp.delete", "zzroute_ftp")
	run("mail.forwarder", `{"source":"info@zzroute.test","destination":"a@outside.example"}`)
	there("forwarder removed", "mail.forwarder", "info@zzroute.test")

	// The mail limit goes to the account's server: none set, the package's, the default's, the account's own.
	for _, step := range []struct{ query, want string }{
		{"UPDATE packages SET mail_per_hour=NULL", "null"}, // the server's own number
		{"UPDATE packages SET mail_per_hour=500", "500"},
		{"UPDATE account_limit_defaults SET lim_mail_per_hour=300", "300"},
		{"UPDATE accounts SET lim_mail_per_hour=0", "0"},
		{"UPDATE accounts SET lim_mail_per_hour=NULL", "300"},
	} {
		exec(step.query)
		run("account.resources", `{"accountId":`+security.Itoa(accountID)+`}`)
		there(step.query, "account.resources", `"mailPerHour":`+step.want+`,`)
	}

	// A PHP setting reaches both servers; a server without that version is left out.
	exec("UPDATE nodes SET php_runtimes='8.3/fpm' WHERE id=?", second)
	run("php.configure", `{"version":"8.3","handler":"fpm","ini":{"memory_limit":"200M"}}`)
	if own, other := took("php.configure", "200M"); own != 1 || other != 1 {
		t.Errorf("php.configure: %d and %d calls, want 1 on each server", own, other)
	}
	// A server's own value goes to it alone, and the next common one leaves it out.
	own := `,"nodeId":` + security.Itoa(second) + `}`
	run("php.configure", `{"version":"8.3","handler":"fpm","ini":{"memory_limit":"300M"}`+own)
	there("php.ini of one server", "php.configure", "300M")
	run("php.extension", `{"version":"8.3","handler":"fpm","extension":"intl","enable":true`+own)
	there("extension of one server", "php.extension", "intl")
	run("ftp.settings", `{"maxClients":7,"maxPerIP":2,"passiveMin":30000,"passiveMax":30010,"banner":"zz"`+own)
	there("FTP server of one server", "ftp.settings", `"maxClients":"7"`)
	run("php.configure", `{"version":"8.3","handler":"fpm","ini":{"memory_limit":"210M"}}`)
	run("ftp.settings", `{"maxClients":9,"maxPerIP":2,"passiveMin":30000,"passiveMax":30010,"banner":"zz"}`)
	if v, ok, err := OwnValue(st, second, "ftp.settings"); !ok || err != nil || v["maxClients"] != "7" {
		t.Errorf("the server's own FTP settings: %v %v %v", v, ok, err)
	}
	if err := ConfigureNodePHP(st, w.Agent, w.endpointOf(t, second), "8.3", "fpm"); err != nil {
		t.Error(err)
	}
	mu.Lock()
	calls = map[string][]string{}
	mu.Unlock()
	if err := ConfigureNodePHP(st, w.Agent, w.endpointOf(t, second), "8.3", "lsphp"); err != nil {
		t.Error(err)
	}
	mu.Lock()
	if last := calls["other"]; len(last) != 1 || !strings.Contains(last[0], "300M") || !strings.Contains(last[0], `"handler":"lsphp"`) {
		t.Errorf("LiteSpeed's PHP on a server with its own PHP-FPM settings: %v", last)
	}
	calls = map[string][]string{}
	mu.Unlock()
	if err := ConfigureNodePHP(st, w.Agent, w.endpointOf(t, second), "8.3", "fpm"); err != nil {
		t.Error(err)
	}
	mu.Lock()
	for _, c := range calls["other"] {
		if strings.Contains(c, "210M") || strings.Contains(c, `"maxClients":"9"`) {
			t.Errorf("a common value reached a server with its own: %s", c)
		}
	}
	if last := calls["other"]; len(last) != 1 || !strings.Contains(last[0], "300M") {
		t.Errorf("a PHP version installed again did not get the server's own settings: %v", last)
	}
	calls = map[string][]string{}
	mu.Unlock()
	exec("DELETE FROM node_setting_servers WHERE node_id=? AND payload<>''", second)

	run("php.configure", `{"version":"8.1","handler":"fpm","ini":{"memory_limit":"200M"}}`)
	if own, other := took("php.configure", "200M"); own != 1 || other != 0 {
		t.Errorf("php.configure of a version the other server lacks: %d and %d calls, want 1 and 0", own, other)
	}

	// A web stack switch of the other server changes that server and its sites only.
	site := "INSERT INTO sites(account_id,node_id,domain,document_root,engine,php_version,status) SELECT ?,?,?,'/home/zzroute/public_html','apache','8.3','active'"
	moved := exec(site, accountID, second, "zzroute.test")
	var stackBefore string
	_ = st.DB.QueryRow("SELECT COALESCE(MAX(setting_value),'') FROM settings WHERE setting_key='web.stack'").Scan(&stackBefore)
	// inBackground runs a job that goes on after processOne, and waits for its end.
	inBackground := func(kind, payload string) (status, note string) {
		t.Helper()
		id := exec("INSERT INTO jobs(type,status,payload) VALUES (?,'queued',?)", kind, payload)
		if err := w.processOne(); err != nil {
			t.Fatal(err)
		}
		for range 60 {
			if _ = st.DB.QueryRow("SELECT status,COALESCE(error,'') FROM jobs WHERE id=?", id).Scan(&status, &note); status == "completed" || status == "failed" {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		return status, note
	}
	exec("INSERT IGNORE INTO php_versions(version,handler,fpm_binary,fpm_service,ini_path,extensions,ini,is_default) VALUES ('8.3','fpm','','','','[]','{}',0)")
	exec(`UPDATE php_versions SET ini='{"memory_limit":"222M"}' WHERE version='8.3' AND handler='fpm'`)
	exec("UPDATE sites SET php_version='8.3' WHERE node_id=?", second)
	status, _ := inBackground("web.stack", `{"stack":"openlitespeed","nodeId":`+security.Itoa(second)+`}`)
	mu.Lock()
	configured := strings.Contains(strings.Join(calls["other"], "\n"), `"handler":"lsphp","ini":{"memory_limit":"222M"}`)
	mu.Unlock()
	if !configured {
		t.Error("LiteSpeed's PHP on the other server did not get the panel's php.ini settings after the switch")
	}
	var nodeStack, engine, stackAfter string
	_ = st.DB.QueryRow("SELECT web_stack FROM nodes WHERE id=?", second).Scan(&nodeStack)
	_ = st.DB.QueryRow("SELECT engine FROM sites WHERE id=?", moved).Scan(&engine)
	_ = st.DB.QueryRow("SELECT COALESCE(MAX(setting_value),'') FROM settings WHERE setting_key='web.stack'").Scan(&stackAfter)
	if status != "completed" || nodeStack != "openlitespeed" || engine != "openlitespeed" || stackAfter != stackBefore {
		t.Errorf("switch of the other server: job %s, its stack %q, its site %q, the panel's setting %q (was %q)", status, nodeStack, engine, stackAfter, stackBefore)
	}
	if own, other := took("web.stack", `"action":"switch"`); own != 0 || other != 1 {
		t.Errorf("the switch: %d calls on the panel's server, %d on the other, want 0 and 1", own, other)
	}
	exec("DELETE FROM jobs WHERE status='queued'")
	if status, note := inBackground("lscache.purge", `{"all":true}`); status != "completed" {
		t.Errorf("emptying every cache: %s %s", status, note)
	}
	if own, other := took("lscache", `"all":true`); own != 1 || other != 1 {
		t.Errorf("emptying every cache: %d calls on the panel's server, %d on the other, want 1 and 1", own, other)
	}
	// A backup that did not fit on its server: the agent wrote it straight to the share. It counts as
	// uploaded there, is not sent again, and the next backup does not build on its empty folder.
	share := exec("INSERT INTO backup_destinations(name,type,config,secret,enabled) VALUES ('zz-share','nfs','{\"host\":\"zz.example\"}','{}',1)")
	exec("INSERT INTO backup_destinations(name,type,config,secret,enabled) VALUES ('zz-far','sftp','{}','{}',1)")
	backup := exec("INSERT INTO backups(account_id,type,kind,status) VALUES (?,'account','full','queued')", accountID)
	mu.Lock()
	results["other backup.create"] = map[string]any{"path": "/var/backups/otono/snapshots/zzroute/20261225T020000Z", "archiveFormat": "offsite", "sizeMb": 5, "checksum": "sha256:x", "kind": "full",
		"offsite": map[string]any{"id": share, "remotePath": "dest:/mnt/zz/cpmove-zzroute-20261225T020000Z.tar.gz"}}
	mu.Unlock()
	status, note := inBackground("backup.create", `{"backupId":`+security.Itoa(backup)+`,"snapshot":true}`)
	if status != "completed" || !strings.Contains(note, "only at the destination zz-share") || !strings.Contains(note, "no copy at zz-far") {
		t.Errorf("a backup straight to the share: %s %q", status, note)
	}
	mu.Lock()
	offered := strings.Join(calls["other"], "\n")
	delete(results, "other backup.create")
	calls = map[string][]string{}
	mu.Unlock()
	if !strings.Contains(offered, `"offsite":[{"config":{"host":"zz.example"},"id":`+security.Itoa(share)) || strings.Contains(offered, "zz-far") {
		t.Errorf("the destinations offered to the agent: %s", offered)
	}
	var format, remote string
	var uploads, queued int
	previous := ""
	_ = st.DB.QueryRow("SELECT archive_format FROM backups WHERE id=? AND status='completed'", backup).Scan(&format)
	_ = st.DB.QueryRow("SELECT COUNT(*),COALESCE(MAX(remote_path),'') FROM backup_uploads WHERE backup_id=? AND destination_id=? AND status='completed'", backup, share).Scan(&uploads, &remote)
	_ = st.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='backup.upload'").Scan(&queued)
	_ = st.DB.QueryRow(previousSnapshotSQL, accountID).Scan(&previous)
	if format != "offsite" || uploads != 1 || !strings.HasPrefix(remote, "dest:/mnt/zz/") || queued != 0 || previous != "" {
		t.Errorf("records: format %q, %d uploads (%s), %d upload jobs, previous %q", format, uploads, remote, queued, previous)
	}
	exec("DELETE FROM backup_uploads")
	exec("DELETE FROM backups WHERE id=?", backup)
	exec("DELETE FROM backup_destinations")

	// The panel's own server, as a job without a server (also those queued by hand).
	if status, note := inBackground("web.stack", `{"stack":"nginx_apache"}`); status != "completed" {
		t.Errorf("a switch of the panel's server: %s %s", status, note)
	}
	if own, other := took("web.stack", `"action":"switch"`); own != 1 || other != 0 {
		t.Errorf("a switch without a server: %d calls on the panel's, %d on the other, want 1 and 0", own, other)
	}
	_ = st.DB.QueryRow("SELECT web_stack FROM nodes WHERE id=?", second).Scan(&nodeStack)
	if stack, _ := st.Setting("web.stack", "").(string); stack != "nginx_apache" || nodeStack != "openlitespeed" {
		t.Errorf("after it: the panel's stack is %q and the other server's %q", stack, nodeStack)
	}
	exec("DELETE FROM jobs WHERE status='queued'")

	// Remote MySQL opens the customers' databases, and never those of a server for the panel only.
	run("database.remote-service", `{"enabled":true}`)
	if own, other := took("database.remote-service", "true"); own != 1 || other != 1 {
		t.Errorf("remote MySQL: %d and %d calls, want 1 on each server", own, other)
	}
	exec("UPDATE nodes SET role='panel' WHERE is_local=1")
	run("database.remote-service", `{"enabled":true}`)
	if own, other := took("database.remote-service", "true"); own != 0 || other != 1 {
		t.Errorf("remote MySQL with a server for the panel only: %d and %d calls, want 0 and 1", own, other)
	}
	// The PHP versions page then lists what the other servers have, and settings go to them.
	StoreNodePHP(st, second, map[string]any{"installed": []any{map[string]any{"version": "8.4", "handler": "fpm"}}})
	run("php.configure", `{"version":"8.4","handler":"fpm","ini":{"memory_limit":"256M"}}`)
	if own, other := took("php.configure", "256M"); own != 0 || other != 1 {
		t.Errorf("PHP settings with a server for the panel only: %d and %d calls, want 0 and 1", own, other)
	}
	var listed int
	if err := st.DB.QueryRow("SELECT COUNT(*) FROM php_versions WHERE version='8.4' AND handler='fpm'").Scan(&listed); err != nil || listed != 1 {
		t.Errorf("PHP 8.4 of the other server is listed %d times: %v", listed, err)
	}
	exec("DELETE FROM php_versions WHERE version='8.4'")
	exec("DELETE FROM node_settings WHERE op='php.configure'")
	exec("UPDATE nodes SET php_runtimes='' WHERE id=?", second)
	exec("UPDATE nodes SET role='all' WHERE is_local=1")

	// Several servers: the next one is queued only when the one before it is switched.
	following := func() (n int) {
		_ = st.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='web.stack' AND status='queued' AND JSON_VALUE(payload,'$.nodeId')=?", second).Scan(&n)
		return n
	}
	next := `","nextNodes":[` + security.Itoa(second) + `]}`
	if status, _ := inBackground("web.stack", `{"stack":"unknown`+next); status != "failed" || following() != 0 {
		t.Errorf("after a failed switch (%s) %d more are queued", status, following())
	}
	if status, note := inBackground("web.stack", `{"stack":"nginx_apache`+next); status != "completed" || following() != 1 {
		t.Errorf("after a switch (%s %s) %d more are queued, want 1", status, note, following())
	}
	// Servers that join later get the choice for all servers once the last one has it.
	common := func() string { v, _ := st.Setting(store.CommonStackKey, "").(string); return v }
	inBackground("web.stack", `{"stack":"unknown","forAll":true}`)
	inBackground("web.stack", `{"stack":"nginx_apache","forAll":true`+next[1:])
	if common() != "" {
		t.Errorf("the choice was kept before the last server had it: %q", common())
	}
	exec("UPDATE jobs SET status='failed' WHERE status='queued'") // the next server's switch and the sites
	if status, _ := inBackground("web.stack", `{"stack":"nginx_apache","forAll":true}`); status != "completed" || common() != "nginx_apache" {
		t.Errorf("after the last server (%s) the choice for new ones is %q", status, common())
	}
	if err := st.SetSetting(store.CommonStackKey, ""); err != nil {
		t.Fatal(err)
	}
	exec("DELETE FROM jobs WHERE status='queued'")

	// A new server becomes like the panel's own: PHP versions and what was set before it joined.
	exec("DELETE FROM node_settings")
	exec("DELETE FROM php_versions")
	php := "INSERT INTO php_versions(version,handler,fpm_binary,fpm_service,ini_path,extensions,ini,is_default) VALUES (?,'fpm','','','','[]',?,0)"
	exec(php, "8.3", `{"memory_limit":"333M"}`)
	exec(php, "8.1", `{"memory_limit":"111M"}`)
	mu.Lock()
	results["own logs.retention"] = map[string]any{"period": "monthly", "rotate": 5, "compress": true, "sizes": map[string]any{}}
	results["own mail.smtpchecks"] = map[string]any{"greylisting": true, "rbls": []string{"zen.spamhaus.org"}, "srs": true}
	results["own mail.scanners"] = map[string]any{"spam": map[string]any{"enabled": true}, "antivirus": map[string]any{"enabled": false}}
	results["own php.fpm.global"] = map[string]any{"settings": map[string]any{"process.max": "300"}}
	results["own mail.relay"] = map[string]any{"enabled": true}
	results["other php.stack"] = map[string]any{"remi": false, "installed": []map[string]any{{"version": "8.3", "handler": "fpm"}}}
	calls = map[string][]string{}
	mu.Unlock()
	if status, note := inBackground("node.php", `{"nodeId":`+security.Itoa(second)+`}`); status != "completed" {
		t.Errorf("node.php: %s %s", status, note)
	}
	mu.Lock()
	asked := strings.Join(calls["other"], "\n")
	mu.Unlock()
	for _, want := range []string{`"action":"enable-remi"`, `"action":"install","handler":"fpm","version":"8.1"`, `"memory_limit":"333M"`, `"rotate":5`, `zen.spamhaus.org`,
		`"antivirus":false,"spam":true`, `"process.max":"300"`, `ftp.settings {`} {
		if !strings.Contains(asked, want) {
			t.Errorf("a new server was not sent %s; it got:\n%s", want, asked)
		}
	}
	mu.Lock()
	calls, results = map[string][]string{}, map[string]map[string]any{}
	mu.Unlock()

	// Old backups of accounts that are gone: each server deletes its own.
	exec("UPDATE backup_settings SET daily_keep=1 WHERE id=1")
	old := "INSERT INTO backups(type,status,tier,username,path,node_id,created_at) VALUES ('account','completed','daily',?,?,?,DATE_SUB(UTC_TIMESTAMP(3), INTERVAL 60 DAY))"
	exec(old, "zzhere", "/var/backups/otono/snapshots/zzhere/1", nil)
	exec(old, "zzthere", "/var/backups/otono/snapshots/zzthere/1", second)
	run("backup.retention", `{}`)
	mu.Lock()
	own, other := strings.Join(calls["own"], "\n"), strings.Join(calls["other"], "\n")
	mu.Unlock()
	if !strings.Contains(own, "snapshots/zzhere/1") || strings.Contains(own, "zzthere") {
		t.Errorf("the panel's server was asked: %s", own)
	}
	if !strings.Contains(other, "snapshots/zzthere/1") || strings.Contains(other, "zzhere") {
		t.Errorf("the other server was asked: %s", other)
	}

	// The certificate of the other server's own name: asked for once it has a public name that
	// points at it, on that server, and not again within a day.
	exec("DELETE FROM jobs")
	exec("UPDATE ssl_settings SET enabled=1,staging=0 WHERE id=1")
	exec("UPDATE nodes SET address='198.51.100.7' WHERE id=?", second)
	pointsAt := "203.0.113.9"
	lookupHost = func(string) ([]string, error) { return []string{pointsAt}, nil }
	t.Cleanup(func() { lookupHost = net.LookupHost })
	says := func(host string, public, valid bool) {
		mu.Lock()
		results["other mail.tls"] = map[string]any{"hostname": host, "hostnamePublic": public, "main": map[string]any{"automatic": valid, "coversHostname": valid}}
		mu.Unlock()
	}
	wanted := func() (n int) {
		QueueServerCertificates(st, w.Agent, "status='online'")
		_ = st.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='ssl.hostname' AND JSON_VALUE(payload,'$.nodeId')=?", second).Scan(&n)
		return n
	}
	says("localhost.localdomain", false, false)
	if wanted() != 0 {
		t.Error("a certificate was asked for a server without a public name")
	}
	says("new.two.example", true, false)
	if wanted() != 0 {
		t.Error("a certificate was asked for a name that points elsewhere")
	}
	named := func() (hostname string) {
		_ = st.DB.QueryRow("SELECT hostname FROM nodes WHERE id=?", second).Scan(&hostname)
		return hostname
	}
	if named() != "two.example" {
		t.Errorf("a name that points elsewhere is stored: %q", named())
	}
	// Joined over an internal network: there is no address to compare the name with.
	exec("UPDATE nodes SET address='10.0.0.5' WHERE id=?", second)
	if _, _, err := ServerCertificate(st, w.Agent, second); err != nil {
		t.Errorf("a server with an internal address: %v", err)
	}
	exec("UPDATE nodes SET address='198.51.100.7' WHERE id=?", second)
	pointsAt = "198.51.100.7"
	exec("UPDATE ssl_settings SET enabled=0 WHERE id=1")
	if wanted() != 0 {
		t.Error("a certificate was asked for while AutoSSL is off")
	}
	exec("UPDATE ssl_settings SET enabled=1 WHERE id=1")
	says("new.two.example", true, true)
	if wanted() != 0 {
		t.Error("a certificate was asked for a server that has one")
	}
	says("new.two.example", true, false)
	if wanted() != 1 || wanted() != 1 {
		t.Error("want one job for the other server's certificate, also after a second scan")
	}
	if named() != "new.two.example" {
		t.Errorf("the server's new name is not stored: %q", named())
	}
	took("", "")
	if err := w.processOne(); err != nil {
		t.Fatal(err)
	}
	there("the other server's certificate", "ssl.hostname", "")
	if wanted() != 1 {
		t.Error("the certificate was asked for again within a day")
	}
	if queued, err := QueueHostnameCertificate(st, 0); err != nil || !queued {
		t.Errorf("the panel's own certificate: %v %v", queued, err)
	}
	if queued, _ := QueueHostnameCertificate(st, 0); queued {
		t.Error("the panel's own certificate was queued twice")
	}
	if err := w.processOne(); err != nil {
		t.Fatal(err)
	}
	if own, other := took("ssl.hostname", ""); own != 1 || other != 0 {
		t.Errorf("the panel's own certificate: %d calls on its server, %d on the other, want 1 and 0", own, other)
	}

	importedArchives(t, w, exec, took, func(server, op string, answer map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		results[server+" "+op] = answer
	}, accountID, second)
}

// importedArchives: a transfer runs on the server it was given, and a restore first copies its
// archive to the account's server.
func importedArchives(t *testing.T, w *Worker, exec func(string, ...any) int64, took func(string, string) (int, int), answer func(server, op string, result map[string]any), accountID, second int64) {
	exec("UPDATE nodes SET php_runtimes='8.1/fpm,8.3/fpm' WHERE id=?", second)
	exec("DELETE FROM php_versions")
	exec("INSERT INTO php_versions(version,handler,fpm_binary,fpm_service,ini_path,extensions,ini) VALUES ('7.4','fpm','','','','[]','{}')")
	if v := w.installedPHPFor(second, "7.4", "apache"); v != "8.1" {
		t.Errorf("PHP 7.4 on a server with 8.1 and 8.3 becomes %q", v)
	}
	if v := w.installedPHPFor(0, "7.4", "apache"); v != "7.4" {
		t.Errorf("PHP 7.4 on the panel's own server becomes %q", v)
	}

	migration := exec("INSERT INTO migrations(kind,username,status,archive_path,account_id) VALUES ('restore','zzroute','queued','/var/backups/otono/migrations/fetched-cpmove-zzroute-20261220T024100Z.tar',?)", accountID)
	answer("own", "backup.read", map[string]any{"data": "eA==", "read": 1, "size": 1})
	answer("other", "migration.upload.chunk", map[string]any{"archivePath": "/var/backups/otono/migrations/fetched-copy.tar"})
	answer("other", "migration.inspect", map[string]any{"userExists": true})
	answer("other", "migration.restore", map[string]any{})
	took("", "")
	id := exec("INSERT INTO jobs(type,status,payload) VALUES ('migration.restore','queued',?)",
		`{"migrationId":`+security.Itoa(migration)+`,"accountId":`+security.Itoa(accountID)+`,"existing":true}`)
	if err := w.processOne(); err != nil {
		t.Fatal(err)
	}
	var status, note, path string
	for i := 0; i < 100 && status != "completed" && status != "failed"; i++ { // it runs beside the queue
		time.Sleep(50 * time.Millisecond)
		_ = w.Store.DB.QueryRow("SELECT status,COALESCE(error,'') FROM jobs WHERE id=?", id).Scan(&status, &note)
	}
	if status != "completed" {
		t.Fatalf("restore of an archive on the panel's server: %s %s", status, note)
	}
	var node int64
	_ = w.Store.DB.QueryRow("SELECT archive_path,node_id FROM migrations WHERE id=?", migration).Scan(&path, &node)
	if path != "/var/backups/otono/migrations/fetched-copy.tar" || node != second {
		t.Errorf("the restore's archive is %s on server %d", path, node)
	}
	if own, other := took("migration.restore", "fetched-copy.tar"); own != 0 || other != 1 {
		t.Errorf("restore of the copy: %d calls on the panel's server, %d on the account's, want 0 and 1", own, other)
	}

	// A server that is gone: the panel's own does not take the transfer over.
	exec("UPDATE jobs SET status='completed' WHERE status='queued'") // what the restore queued
	transfer := exec("INSERT INTO migrations(kind,source_host,source_account,status,node_id) VALUES ('transfer','source.example','zzmoved','queued',999999)")
	exec("INSERT INTO jobs(type,status,payload) VALUES ('migration.transfer','queued',?)", `{"migrationId":`+security.Itoa(transfer)+`}`)
	if err := w.processOne(); err != nil {
		t.Fatal(err)
	}
	if _ = w.Store.DB.QueryRow("SELECT status,message FROM migrations WHERE id=?", transfer).Scan(&status, &note); status != "failed" {
		t.Errorf("a transfer to a server that is gone: %s %s", status, note)
	}
	if own, other := took("migration.transfer", ""); own != 0 || other != 0 {
		t.Error("a transfer to a server that is gone was started elsewhere")
	}
}

func (w *Worker) endpointOf(t *testing.T, node int64) (endpoint string) {
	t.Helper()
	if err := w.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE id=?", node).Scan(&endpoint); err != nil {
		t.Fatal(err)
	}
	return endpoint
}

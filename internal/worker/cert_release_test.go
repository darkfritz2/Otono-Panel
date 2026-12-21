package worker

import (
	"os"
	"strings"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

// TestPendingCertificateReleasedLive: a certificate left pending without a job (a panel
// restart during the issue) is released, one whose job waits is not. It needs an empty
// scratch database whose name starts with zz.
func TestPendingCertificateReleasedLive(t *testing.T) {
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
	user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzcert','zzcert@outside.example','x','account','active')")
	account := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT ?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),'zzcert.test','zzcert','/home/zzcert','active'", user)
	cert := func(domain, age string) int64 {
		return exec("INSERT INTO certificates(account_id,domain,kind,status,created_at) VALUES (?,?,'acme','pending',UTC_TIMESTAMP(3) - INTERVAL "+age+")", account, domain)
	}
	lost, fresh, waiting := cert("lost.zzcert.test", "10 MINUTE"), cert("fresh.zzcert.test", "5 SECOND"), cert("waiting.zzcert.test", "10 MINUTE")
	exec("INSERT INTO jobs(type,status,payload) VALUES ('ssl.issue','queued',JSON_OBJECT('certificateId',?))", waiting)

	// Backups and uploads cut off the same way: the old ones without a job end as failed.
	backup := func(age string) int64 {
		return exec("INSERT INTO backups(account_id,type,kind,status,created_at) VALUES (?,'account','full','queued',UTC_TIMESTAMP(3) - INTERVAL "+age+")", account)
	}
	lostBackup, freshBackup, waitingBackup := backup("10 MINUTE"), backup("5 SECOND"), backup("10 MINUTE")
	exec("INSERT INTO jobs(type,status,payload) VALUES ('backup.create','queued',JSON_OBJECT('backupId',?))", waitingBackup)
	destination := exec("INSERT INTO backup_destinations(name,type,config,secret,enabled) VALUES ('zz','local','{}','{}',1)")
	upload := func(age string) int64 {
		return exec("INSERT INTO backup_uploads(backup_id,destination_id,status,created_at) VALUES (?,?,'queued',UTC_TIMESTAMP(3) - INTERVAL "+age+")", waitingBackup, destination)
	}
	lostUpload, freshUpload, waitingUpload := upload("10 MINUTE"), upload("5 SECOND"), upload("10 MINUTE")
	exec("INSERT INTO jobs(type,status,payload) VALUES ('backup.upload','queued',JSON_OBJECT('uploadId',?))", waitingUpload)

	(&Worker{Store: st}).releaseHomeBackups()

	for table, rows := range map[string]map[int64]string{
		"backups":        {lostBackup: "failed", freshBackup: "queued", waitingBackup: "queued"},
		"backup_uploads": {lostUpload: "failed", freshUpload: "queued", waitingUpload: "queued"},
	} {
		for id, want := range rows {
			var status string
			if err := st.DB.QueryRow("SELECT status FROM "+table+" WHERE id=?", id).Scan(&status); err != nil || status != want {
				t.Errorf("%s %d: status %q (%v), want %q", table, id, status, err, want)
			}
		}
	}

	for id, want := range map[int64]string{lost: "failed", fresh: "pending", waiting: "pending"} {
		var status string
		if err := st.DB.QueryRow("SELECT status FROM certificates WHERE id=?", id).Scan(&status); err != nil || status != want {
			t.Errorf("certificate %d: status %q (%v), want %q", id, status, err, want)
		}
	}
}

func TestRedirectTarget(t *testing.T) {
	for target, want := range map[string]bool{
		"https://example.com/shop?a=1": true, "http://example.com": true,
		"": false, "ftp://example.com": false, "https://example.com/ x": false, "https://example.com/\"": false,
		"https://example.com/\nServerName x": false, "javascript:alert(1)": false, "https://": false,
		"https://a.com/;}server{": false, "https://a.com/$x": false, "https://a.com/`id`": false,
	} {
		if redirectTargetRE.MatchString(target) != want {
			t.Errorf("%q: want %v", target, want)
		}
	}
}

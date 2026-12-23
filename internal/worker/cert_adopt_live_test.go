package worker

import (
	"database/sql"
	"os"
	"strings"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/store"
)

// TestAdoptCertificatesLive: a restore gives a domain the authority an administrator chose for it,
// also when its certificate did not come back. It needs a scratch database (name starts with zz).
func TestAdoptCertificatesLive(t *testing.T) {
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
	user := exec("INSERT INTO users(username,email,password_hash,role,status) VALUES ('zzadopt','zzadopt@outside.example','x','account','active')")
	account := exec("INSERT INTO accounts(user_id,package_id,node_id,domain,username,home_dir,status) SELECT ?,(SELECT MIN(id) FROM packages),(SELECT MIN(id) FROM nodes),'zzadopt.test','zzadopt','/home/zzadopt','active'", user)
	authority := exec("INSERT INTO acme_authorities(name,directory) VALUES ('zz adopt','https://acme.zzadopt.test/directory')")
	answers := map[string]map[string]any{}
	site := func(domain string, usable, trusted bool) {
		exec("INSERT INTO sites(account_id,node_id,domain,document_root,site_type) SELECT id,node_id,?,?,'addon' FROM accounts WHERE id=?", domain, "/home/zzadopt/"+domain, account)
		answers[domain] = map[string]any{"usable": usable, "trusted": trusted, "issuer": "zz", "notAfter": "2030-01-01T00:00:00Z", "certificatePath": "/etc/otono/ssl/" + domain + ".crt"}
	}
	site("own.zzadopt.test", true, true)       // the chosen authority, certificate back
	site("le.zzadopt.test", true, true)        // Let's Encrypt chosen
	site("default.zzadopt.test", true, true)   // no choice
	site("gone.zzadopt.test", false, false)    // the chosen authority, no certificate
	site("bought.zzadopt.test", true, false)   // the customer's own, from an unknown authority
	site("unknown.zzadopt.test", true, true)   // an authority this panel does not have
	site("imported.zzadopt.test", true, true)  // not ordered: an authority in the backup is ignored
	site("waiting.zzadopt.test", false, false) // chosen, its order had failed at the backup: no kind
	kinds := map[string]any{"bought.zzadopt.test": "imported", "imported.zzadopt.test": "imported"}
	for domain := range answers {
		if kinds[domain] == nil && domain != "waiting.zzadopt.test" {
			kinds[domain] = "acme"
		}
	}
	const own = "https://acme.zzadopt.test/directory"
	authorities := map[string]any{"own.zzadopt.test": own, "le.zzadopt.test": "", "gone.zzadopt.test": own, "unknown.zzadopt.test": "https://elsewhere.test/directory", "imported.zzadopt.test": own, "waiting.zzadopt.test": own}
	info := func(domain any) (map[string]any, error) { return answers[domain.(string)], nil }
	notes := (&Worker{Store: st}).adoptCertificates(account, info, kinds, authorities)
	// Named: the authority this panel does not have, and the certificate of an unknown authority. Not
	// named: a domain whose authority an administrator chose here.
	if text := strings.Join(notes, "\n"); len(notes) != 2 || !strings.Contains(text, "authority of unknown.zzadopt.test") || !strings.Contains(text, "a certificate of bought.zzadopt.test") {
		t.Errorf("notes %q, want one about unknown.zzadopt.test and one about bought.zzadopt.test", notes)
	}
	type row struct {
		kind, status string
		authority    any // nil: the AutoSSL default
	}
	for domain, want := range map[string]*row{
		"own.zzadopt.test":      {"acme", "active", authority},
		"le.zzadopt.test":       {"acme", "active", int64(0)},
		"default.zzadopt.test":  {"acme", "active", nil},
		"gone.zzadopt.test":     {"acme", "failed", authority},
		"bought.zzadopt.test":   {"imported", "active", nil},
		"unknown.zzadopt.test":  {"acme", "active", nil},
		"imported.zzadopt.test": {"imported", "active", nil},
		"waiting.zzadopt.test":  {"acme", "failed", authority},
	} {
		var got row
		var id sql.NullInt64
		err := st.DB.QueryRow("SELECT kind,status,authority_id FROM certificates WHERE account_id=? AND domain=?", account, domain).Scan(&got.kind, &got.status, &id)
		if want == nil {
			if err != sql.ErrNoRows {
				t.Errorf("%s: a row was written (%v, %v)", domain, got, err)
			}
			continue
		}
		if id.Valid {
			got.authority = id.Int64
		}
		if err != nil || got != *want {
			t.Errorf("%s: %+v (%v), want %+v", domain, got, err, *want)
		}
	}
	// Without the list (an uploaded archive) nothing is chosen.
	exec("DELETE FROM certificates WHERE account_id=?", account)
	(&Worker{Store: st}).adoptCertificates(account, info, kinds, nil)
	var chosen int
	_ = st.DB.QueryRow("SELECT COUNT(*) FROM certificates WHERE account_id=? AND authority_id IS NOT NULL", account).Scan(&chosen)
	if chosen != 0 {
		t.Errorf("%d rows got an authority from an archive without the list", chosen)
	}
}

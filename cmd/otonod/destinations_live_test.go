package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"otonopanel/v3/internal/security"
)

// TestResealDestinationsLive: the destinations after a panel restore, where some are sealed with the
// restored key and some with the new server's. It needs an empty scratch database (name starts with zz).
func TestResealDestinationsLive(t *testing.T) {
	dsn := os.Getenv("OTONO_TEST_DSN")
	if dsn == "" {
		t.Skip("OTONO_TEST_DSN not set")
	}
	if !strings.Contains(dsn, "/zz") {
		t.Fatal("OTONO_TEST_DSN must name a database that starts with zz")
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE backup_destinations(id BIGINT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(120), type VARCHAR(20), config LONGTEXT, secret LONGTEXT, enabled INT)"); err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{}
	for _, name := range []string{"a", "b"} {
		keys[name] = filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(keys[name], []byte(strings.Repeat(name, 64)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	add := func(key, name, config, password string, enabled int) {
		t.Helper()
		if err := security.LoadTOTPKey(keys[key]); err != nil {
			t.Fatal(err)
		}
		secret, err := security.SealDestination([]byte(`{"password":"` + password + `"}`))
		if err == nil {
			_, err = db.Exec("INSERT INTO backup_destinations(name,type,config,secret,enabled) VALUES (?,'ftp',?,?,?)", name, config, secret, enabled)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	const old, fresh = "b", "a" // the restored panel's key, the new server's
	add(old, "nas", "{}", "one", 1)
	add(fresh, "same nas (added here)", "{}", "one", 0)
	add(fresh, "nas with another login (added here)", "{}", "two", 0)
	if _, err := db.Exec("INSERT INTO backup_destinations(name,type,config,secret,enabled) VALUES ('from before sealing','ftp','{}','{\"password\":\"three\"}',1)"); err != nil {
		t.Fatal(err)
	}
	if err := security.LoadTOTPKey(keys[old]); err != nil {
		t.Fatal(err)
	}
	if _, err := sealDestinations(db, func(raw []byte) ([]byte, error) { return security.ResealDestination(raw, keys[fresh]) }); err != nil {
		t.Fatal(err)
	}
	if err := dropDoubleDestinations(db); err != nil {
		t.Fatal(err)
	}
	list, err := readDestinations(db)
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, d := range list {
		secret, err := security.OpenDestination(d.secret)
		if err != nil || !strings.Contains(string(d.secret), "enc:v1:") {
			t.Errorf("%s: %s: %v", d.name, d.secret, err)
			continue
		}
		got += d.name + "=" + secret["password"].(string) + ";"
	}
	if want := "nas=one;nas with another login (added here)=two;from before sealing=three;"; got != want {
		t.Errorf("got %s\nwant %s", got, want)
	}
	if n, err := sealDestinations(db, security.SealDestination); n != 0 || err != nil {
		t.Errorf("the next start changed %d: %v", n, err)
	}
}

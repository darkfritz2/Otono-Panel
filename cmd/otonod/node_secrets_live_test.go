package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// TestSealNodeSecretsLive: keys and settings stored before the key file existed are encrypted once it is
// there. It needs an empty scratch database whose name starts with zz.
func TestSealNodeSecretsLive(t *testing.T) {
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
	for _, query := range []string{
		"INSERT INTO nodes(name,hostname,role,endpoint,status,agent_client_key) VALUES ('zz-k','k.example','all','tls://k.example:7443','online','PLAIN KEY')",
		"INSERT INTO node_settings(name,op,payload) VALUES ('zz-s','mail.smtpchecks','{\"rbls\":[\"PLAIN\"]}')",
		"INSERT INTO node_setting_servers(node_id,name,op,payload) SELECT id,'zz-s','mail.relay','{\"password\":\"PLAIN\"}' FROM nodes WHERE name='zz-k'",
	} {
		if _, err := st.DB.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(t.TempDir(), "totp.key")
	if err := os.WriteFile(file, []byte(strings.Repeat("ab", 32)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := security.LoadTOTPKey(file); err != nil {
		t.Fatal(err)
	}
	if n, err := sealNodeSecrets(st.DB); n != 3 || err != nil {
		t.Fatalf("%d encrypted, %v", n, err)
	}
	if n, err := sealNodeSecrets(st.DB); n != 0 || err != nil {
		t.Errorf("again: %d encrypted, %v", n, err)
	}
	var key, payload string
	if err := st.DB.QueryRow("SELECT agent_client_key,(SELECT CONCAT(s.payload,o.payload) FROM node_settings s JOIN node_setting_servers o USING(name) WHERE name='zz-s') FROM nodes WHERE name='zz-k'").Scan(&key, &payload); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(key+payload, "PLAIN") {
		t.Error("still in clear")
	}
	if plain, err := security.OpenNodeKey(key); plain != "PLAIN KEY" || err != nil {
		t.Errorf("opened: %q, %v", plain, err)
	}
}

package security

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func useTestKey(t *testing.T, digit string) (path string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "totp.key")
	if err := os.WriteFile(path, []byte(strings.Repeat(digit, 64)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := LoadTOTPKey(path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { totpKey.Lock(); totpKey.key = nil; totpKey.Unlock() })
	return path
}

func TestJobPayload(t *testing.T) {
	if got := SealJobSecret("plain"); got != "plain" {
		t.Fatalf("without a key: %q", got)
	}
	useTestKey(t, "a")
	// A password that looks sealed is sealed all the same.
	payload := map[string]any{"password": "enc:v1:mine", "token": "", "mailboxId": 7, "certificate": "public"}
	raw, _ := json.Marshal(SealJobPayload(payload))
	if strings.Contains(string(raw), "enc:v1:mine") || payload["password"] != "enc:v1:mine" {
		t.Fatalf("stored %s, caller's map %v", raw, payload)
	}
	opened, err := OpenJobPayload(raw)
	var out map[string]any
	_ = json.Unmarshal(opened, &out)
	if err != nil || out["password"] != "enc:v1:mine" || out["token"] != "" || out["mailboxId"] != 7.0 || out["certificate"] != "public" {
		t.Fatalf("opened %s: %v", opened, err)
	}
	// A value the job's handler opens itself passes through untouched, as does a payload without secrets.
	own, _ := SealTOTP(12, "x")
	for _, same := range []string{`{"password":"` + own + `","b":1}`, `{"b" : 1}`, `not json`} {
		if got, err := OpenJobPayload([]byte(same)); err != nil || string(got) != same {
			t.Errorf("%s became %s: %v", same, got, err)
		}
	}
	useTestKey(t, "b")
	if _, err := OpenJobPayload(raw); err == nil {
		t.Error("opened with another key")
	}
}

func TestDestinationSecrets(t *testing.T) {
	old := useTestKey(t, "a")
	raw := []byte(`{"password":"p","port":21,"user":""}`)
	sealed, err := SealDestination(raw)
	if err != nil || strings.Contains(string(sealed), `"p"`) {
		t.Fatalf("%s: %v", sealed, err)
	}
	if again, _ := SealDestination(sealed); string(again) != string(sealed) {
		t.Error("a sealed one was sealed again")
	}
	// The restored server's key: only what is sealed again opens.
	useTestKey(t, "b")
	if _, err := OpenDestination(sealed); err == nil {
		t.Fatal("opened with another key")
	}
	moved, err := ResealDestination(sealed, old)
	if err != nil {
		t.Fatal(err)
	}
	if secret, err := OpenDestination(moved); err != nil || secret["password"] != "p" || secret["port"] != 21.0 {
		t.Errorf("moved %v: %v", secret, err)
	}
}

// TestJobPayloadUnopenable: what SealJobSecret returns when sealing fails must stop the job.
func TestJobPayloadUnopenable(t *testing.T) {
	if _, err := OpenJobPayload([]byte(`{"password":"` + jobSealPrefix + totpSealPrefix + `"}`)); err == nil {
		t.Error("the job would run without its password")
	}
}

// A payload stored before the key existed is sealed afterwards, once.
func TestSealStoredJobPayload(t *testing.T) {
	raw := []byte(`{"mailboxId":7,"password":"plain-pw"}`)
	if _, changed := SealStoredJobPayload(raw); changed {
		t.Fatal("sealed without a key")
	}
	useTestKey(t, "a")
	sealed, changed := SealStoredJobPayload(raw)
	if !changed || strings.Contains(string(sealed), "plain-pw") {
		t.Fatalf("not sealed: %s", sealed)
	}
	if _, again := SealStoredJobPayload(sealed); again {
		t.Fatal("sealed twice")
	}
	opened, err := OpenJobPayload(sealed)
	if err != nil || !strings.Contains(string(opened), `"plain-pw"`) || !strings.Contains(string(opened), `"mailboxId":7`) {
		t.Fatalf("opened: %s, %v", opened, err)
	}
}

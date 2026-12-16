package selfupdate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func TestVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	key := base64.StdEncoding.EncodeToString(pub)
	raw := []byte(`{"version":"3.0.1"}`)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw))
	if err := Verify(key, raw, sig+"\n"); err != nil {
		t.Fatalf("good signature refused: %v", err)
	}
	if Verify(key, []byte(`{"version":"3.0.2"}`), sig) == nil {
		t.Fatal("changed manifest accepted")
	}
	if Verify(key, raw, "bm90LWEtc2ln") == nil {
		t.Fatal("malformed signature accepted")
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if Verify(base64.StdEncoding.EncodeToString(other), raw, sig) == nil {
		t.Fatal("other key accepted")
	}
	if Verify("REPLACE_ME", raw, sig) == nil {
		t.Fatal("unset key accepted")
	}
}

func TestValidate(t *testing.T) {
	sum := strings.Repeat("a", 64)
	good := Manifest{Version: "3.0.1", Tarball: "otono-3.0.1-linux-amd64.tar.gz", TarballSHA256: sum, Expires: "2030-01-01T00:00:00Z",
		Files: []File{{Name: "otonod", SHA256: sum, Size: 10}, {Name: "otono-agent", SHA256: sum, Size: 10}}}
	if err := good.Validate(); err != nil {
		t.Fatalf("good manifest refused: %v", err)
	}
	bad := map[string]func(m *Manifest){
		"version":       func(m *Manifest) { m.Version = "3.0" },
		"tarball path":  func(m *Manifest) { m.Tarball = "../x.tar.gz" },
		"tarball sum":   func(m *Manifest) { m.TarballSHA256 = "xyz" },
		"unknown file":  func(m *Manifest) { m.Files = append(m.Files, File{Name: "../bin/sh", SHA256: sum, Size: 1}) },
		"duplicate":     func(m *Manifest) { m.Files = append(m.Files, m.Files[0]) },
		"missing agent": func(m *Manifest) { m.Files = m.Files[:1] },
		"size":          func(m *Manifest) { m.Files = []File{{Name: "otonod", SHA256: sum, Size: 0}, m.Files[1]} },
		"expiry":        func(m *Manifest) { m.Expires = "" },
	}
	for name, change := range bad {
		m := good
		m.Files = append([]File(nil), good.Files...)
		change(&m)
		if m.Validate() == nil {
			t.Errorf("%s: bad manifest accepted", name)
		}
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"3.0.1", "3.0.0", true}, {"3.0.0", "3.0.0", false}, {"3.0.0", "3.0.1", false},
		{"3.10.0", "3.9.9", true}, {"4.0.0", "3.99.99", true}, {"2.9.9", "3.0.0", false},
	} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

func TestBaseURL(t *testing.T) {
	for _, ok := range []string{"https://updates.example.com/otono", "http://10.0.0.1:8080/x/"} {
		if _, err := BaseURL(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"ftp://x/y", "https://user:pw@x/y", "https://x/y?a=1", "file:///etc", ""} {
		if _, err := BaseURL(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

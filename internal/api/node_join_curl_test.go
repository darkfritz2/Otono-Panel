package api

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"otonopanel/v3/deploy"
)

// The command the panel shows and the settings join.sh gives curl, run with the real curl
// against a server with a self-signed certificate: the right pin gets through and brings
// the token, a wrong pin does not, although both say "insecure".
func TestJoinCurlPin(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Skip("no curl")
	}
	var got string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		_, _ = w.Write([]byte("answer"))
	}))
	defer server.Close()
	pin, err := certPin(&tls.Certificate{Leaf: server.Certificate()})
	if err != nil {
		t.Fatal(err)
	}
	wrong := "sha256//" + strings.Repeat("A", 43) + "="
	// join.sh's own line, so that this test follows the script.
	line := regexp.MustCompile(`printf '(silent[^']*)' "\$PIN" "\$TOKEN"`).FindSubmatch(deploy.NodeJoin)
	if line == nil {
		t.Fatal("join.sh no longer writes its curl settings as this test expects")
	}
	format := strings.ReplaceAll(string(line[1]), `\n`, "\n")
	run := func(pin string, args ...string) (string, error) {
		config := filepath.Join(t.TempDir(), "curl")
		text := strings.Replace(strings.Replace(format, "%s", pin, 1), "%s", "the-token", 1)
		if err := os.WriteFile(config, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(curl, append([]string{"-K", config}, args...)...).CombinedOutput()
		return string(out), err
	}
	if out, err := run(pin, server.URL+"/join/status"); err != nil || out != "answer" || got != "Bearer the-token" {
		t.Errorf("the right pin: %q %v, token %q", out, err, got)
	}
	if out, err := run(wrong, server.URL+"/join/status"); err == nil {
		t.Errorf("a wrong pin got an answer: %q", out)
	}
	// The pasted command's own curl call.
	if out, err := exec.Command(curl, "-fsSk", "--pinnedpubkey", pin, server.URL+"/join/join.sh").Output(); err != nil || string(out) != "answer" {
		t.Errorf("the command with the right pin: %q %v", out, err)
	}
	if out, err := exec.Command(curl, "-fsSk", "--pinnedpubkey", wrong, server.URL+"/join/join.sh").Output(); err == nil {
		t.Errorf("the command with a wrong pin got an answer: %q", out)
	}
}

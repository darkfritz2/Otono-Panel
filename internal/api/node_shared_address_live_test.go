package api

// Two servers behind one router: each keeps its own entry and keys, and a server that is still there
// never loses its entry to another machine from the same address. Needs what access_live_test.go says.

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"otonopanel/v3/internal/security"
)

func TestLiveNodeSharedAddress(t *testing.T) {
	l := newLive(t)
	agent := l.agent()
	agent.results = map[string]map[string]any{"node.sign": {"caCert": "CA", "serverCert": "SERVER", "clientCert": "CLIENT", "clientKey": "KEY", "fingerprint": "sha256:ab", "expiresAt": "2030-01-02T03:04:05Z"}}
	l.exec("DELETE FROM nodes WHERE is_local=0")
	t.Cleanup(func() { l.exec("DELETE FROM nodes WHERE is_local=0") })
	crt, key, err := selfSignedPair(t.TempDir(), "panel.test")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.LoadX509KeyPair(crt, key)
	if err != nil {
		t.Fatal(err)
	}
	oldCert, oldLookup := panelCertFor, lookupHost
	panelCertFor = func(string) (*tls.Certificate, error) { return &pair, nil }
	lookupHost = func(string) ([]string, error) { return []string{"198.51.100.7"}, nil }
	t.Cleanup(func() { panelCertFor, lookupHost = oldCert, oldLookup })

	admin := l.browser()
	admin.userPort = false
	if admin.login("admin", testPassword) != 200 {
		t.Fatal("administrator sign-in")
	}
	command := func(body map[string]any) (int64, *person) {
		t.Helper()
		out := admin.want(200, "POST", "/api/nodes/join-command", body)
		c := l.bearer(regexp.MustCompile(`'([0-9a-f]{64})'$`).FindStringSubmatch(out["command"].(string))[1])
		c.userPort, c.ip = false, "198.51.100.7"
		return int64(out["id"].(float64)), c
	}
	is := func(id int64, endpoint, address string) {
		t.Helper()
		if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND endpoint=? AND address=?", id, endpoint, address) != 1 {
			t.Errorf("server %d is not at %s with the address %s", id, endpoint, address)
		}
	}
	for _, bad := range []string{"127.0.0.1", "router.example:7444", "198.51.100.7:0", "198.51.100.7:99999", "198.51.100.7:7444/x", "0.0.0.0:7444"} {
		admin.want(400, "POST", "/api/nodes/join-command", map[string]any{"reach": bad})
	}

	// An entry that was planned with this address and never joined does not hold it.
	l.exec("INSERT INTO nodes(name,role,endpoint,address,status,is_local) VALUES ('zz-planned','edge','joining://zz-planned','198.51.100.7','joining',0)")
	first, server := command(map[string]any{})
	server.want(200, "POST", "/join/csr", map[string]any{"csr": "request", "address": "10.0.0.5"})
	is(first, "tls://198.51.100.7:7443", "198.51.100.7")

	second, server := command(map[string]any{"reach": " 198.51.100.7:7444 "})
	agent.took("", "")
	// Its host name points to the shared address, where the first one answers: not taken over.
	server.want(200, "POST", "/join/csr", map[string]any{"csr": "request", "address": "10.0.0.6", "hostname": "node2.example"})
	if agent.took("node.sign", `"ips":["198.51.100.7"]`) != 1 {
		t.Error("the certificate is not for the address the panel connects to")
	}
	is(first, "tls://198.51.100.7:7443", "198.51.100.7")
	is(second, "tls://198.51.100.7:7444", "10.0.0.6")
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND hostname='10.0.0.6'", second) != 1 {
		t.Error("the host name of the shared address was taken over")
	}
	admin.want(409, "POST", "/api/nodes/join-command", map[string]any{"reach": "198.51.100.7:7444"})
	admin.want(409, "POST", "/api/nodes/join-command", map[string]any{"reach": "198.51.100.7"})

	// Installed again: a new command from its card, which keeps the way to it and its public address.
	admin.want(200, "PATCH", "/api/nodes/"+security.Itoa(second), map[string]any{"address": "8.8.4.4"})
	_, server = command(map[string]any{"id": second})
	server.want(200, "POST", "/join/csr", map[string]any{"csr": "request", "address": "10.0.0.6"})
	is(first, "tls://198.51.100.7:7443", "198.51.100.7")
	is(second, "tls://198.51.100.7:7444", "8.8.4.4")

	// Without an internal address there is nothing to tell the third one by; the command stays valid.
	third, server := command(map[string]any{"reach": "198.51.100.7:7445"})
	server.want(409, "POST", "/join/csr", map[string]any{"csr": "request", "address": "8.8.8.8"})
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND joined_at IS NULL", third) != 1 {
		t.Error("the refused request used the command up")
	}

	// A machine that comes to the endpoint of a server that still answers.
	at := answeringAgent(t)
	last, server := command(map[string]any{"reach": at})
	pin := "sha256:" + strings.Repeat("a", 64)
	there := l.exec("INSERT INTO nodes(name,role,endpoint,address,status,is_local,cert_fingerprint) VALUES ('zz-there','edge',?,'192.0.2.77','online',0,?)", "tls://"+at, "sha256:"+strings.Repeat("b", 64)+","+pin)
	for _, other := range []string{"", "sha256:" + strings.Repeat("c", 64), "sha256:"} {
		if out := server.want(409, "POST", "/join/csr", map[string]any{"csr": "request", "certificate": other}); !strings.Contains(toText(out), "zz-there answers") {
			t.Errorf("another machine at a server's endpoint: %v", out)
		}
	}
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=?", there) != 1 || l.count("SELECT COUNT(*) FROM nodes WHERE id=? AND joined_at IS NULL", last) != 1 {
		t.Error("the entry of the server that answers is gone, or the command is used up")
	}
	// The same machine has that server's certificate: it takes the entry's place.
	server.want(200, "POST", "/join/csr", map[string]any{"csr": "request", "certificate": pin})
	if l.count("SELECT COUNT(*) FROM nodes WHERE id=?", there) != 0 {
		t.Error("two entries for one machine")
	}
	l.exec("DELETE FROM nodes WHERE is_local=0")
}

// answeringAgent is a stand-in for another server's agent, on an address of this machine that is not a
// loopback one. It says yes to everything.
func answeringAgent(t *testing.T) string {
	t.Helper()
	var own net.IP
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
			own = n.IP
			break
		}
	}
	if own == nil {
		t.Skip("this machine has no address besides its loopback one")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{own}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	certPEM, keyPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	dir := t.TempDir()
	for name, data := range map[string][]byte{"c": certPEM, "k": keyPEM} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("OTONO_AGENT_CLIENT_CERT", filepath.Join(dir, "c"))
	t.Setenv("OTONO_AGENT_CLIENT_KEY", filepath.Join(dir, "k"))
	t.Setenv("OTONO_AGENT_CA", filepath.Join(dir, "c"))
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", net.JoinHostPort(own.String(), "0"), &tls.Config{Certificates: []tls.Certificate{pair}})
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
			go func() {
				defer conn.Close()
				if _, err := bufio.NewReader(conn).ReadBytes('\n'); err == nil {
					_, _ = conn.Write([]byte(`{"ok":true,"result":{}}` + "\n"))
				}
			}()
		}
	}()
	return listener.Addr().String()
}

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"otonopanel/v3/internal/agent"
)

func testCSR(t *testing.T, key any, dns []string) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "whatever"}, DNSNames: dns}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// A joining server gets a certificate for the names the panel gives, never for the names in
// its own request, and its private key is not written on the panel's side.
func TestNodeSign(t *testing.T) {
	old := nodesDir
	nodesDir = t.TempDir()
	defer func() { nodesDir = old }()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr := testCSR(t, key, []string{"panel.example", "evil.example"})
	out, err := nodeSign(map[string]any{"name": "node-2", "csr": csr, "dns": []any{"Node2.Example."}, "ips": []any{"10.0.0.20"}})
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(out["serverCert"].(string)))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "node2.example" {
		t.Errorf("names in the certificate: %v", cert.DNSNames)
	}
	if len(cert.IPAddresses) != 1 || cert.IPAddresses[0].String() != "10.0.0.20" {
		t.Errorf("addresses in the certificate: %v", cert.IPAddresses)
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		t.Error("the certificate is not for the request's key")
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(out["caCert"].(string)))
	// otonod dials tls://10.0.0.20:7443: the address must verify as such.
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: "10.0.0.20", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Errorf("the certificate does not verify for the node's address: %v", err)
	}
	if _, has := out["serverKey"]; has {
		t.Error("a server key came back")
	}
	if _, err := os.Stat(filepath.Join(nodesDir, "node-2", "server.key")); err == nil {
		t.Error("a server key was written")
	}
	if info, err := os.Stat(filepath.Join(nodesDir, "node-2", "client.key")); err != nil || info.Mode().Perm() != 0600 {
		t.Errorf("client key: %v %v", info, err)
	}

	if _, err := nodeForget(map[string]any{"name": "../node-2"}); err == nil {
		t.Error("a path was taken as a node name")
	}
	if _, err := nodeForget(map[string]any{"name": "node-2"}); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(nodesDir, "node-2")); err == nil {
		t.Error("the keys of a forgotten node are still there")
	}

	weak, _ := rsa.GenerateKey(rand.Reader, 2048)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	forged := []byte(csr)
	forged[len(forged)/2] ^= 1 // a changed request: the signature no longer fits, or it does not parse
	for what, payload := range map[string]map[string]any{
		"a changed request":     {"name": "node-2", "csr": string(forged), "ips": []any{"10.0.0.20"}},
		"a short RSA key":       {"name": "node-2", "csr": testCSR(t, weak, nil), "ips": []any{"10.0.0.20"}},
		"no name and address":   {"name": "node-2", "csr": testCSR(t, other, nil)},
		"a wildcard name":       {"name": "node-2", "csr": csr, "dns": []any{"*.example"}},
		"a name with a newline": {"name": "node-2", "csr": csr, "dns": []any{"a.example\nb"}},
		"a bad address":         {"name": "node-2", "csr": csr, "ips": []any{"10.0.0.999"}},
		"a path as node name":   {"name": "../x", "csr": csr, "ips": []any{"10.0.0.20"}},
		"not a request":         {"name": "node-2", "csr": strings.Replace(csr, "CERTIFICATE REQUEST", "CERTIFICATE", 2), "ips": []any{"10.0.0.20"}},
	} {
		if _, err := nodeSign(payload); err == nil {
			t.Errorf("%s was signed", what)
		}
	}
}

// The whole way a joined server is reached: its own key, the certificate node.sign made for
// the request, the agent's TLS listener with those, and otonod's client with what the panel
// stores. A client with another CA's certificate is turned away.
func TestNodeSignTransport(t *testing.T) {
	old := nodesDir
	nodesDir = t.TempDir()
	defer func() { nodesDir = old }()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	out, err := nodeSign(map[string]any{"name": "node-2", "csr": testCSR(t, key, nil), "ips": []any{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	pair, err := tls.X509KeyPair([]byte(out["serverCert"].(string)), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(out["caCert"].(string)))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go serveAgentTLS(listener, &tls.Config{Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13}, 5*time.Second, handle)

	endpoint := "tls://" + listener.Addr().String()
	stored := agent.Credentials{CACert: out["caCert"].(string), ClientCert: out["clientCert"].(string), ClientKey: out["clientKey"].(string), Fingerprint: out["fingerprint"].(string)}
	agent.SetCredentialResolver(func(string) (agent.Credentials, error) { return stored, nil })
	defer agent.SetCredentialResolver(nil)
	answer, err := (agent.Client{}).Call(endpoint, "node.ping", map[string]any{})
	if err != nil || answer["agent"] != "otono-agent-v3" {
		t.Fatalf("the panel does not reach the node: %v %v", answer, err)
	}
	// Another node's certificates: this agent does not know their CA.
	other, err := nodeSign(map[string]any{"name": "node-3", "csr": testCSR(t, key, nil), "ips": []any{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	stored.ClientCert, stored.ClientKey = other["clientCert"].(string), other["clientKey"].(string)
	if _, err := (agent.Client{}).Call(endpoint, "node.ping", map[string]any{}); err == nil {
		t.Error("a client of another node was let in")
	}
	// A wrong fingerprint in the panel's database: the panel refuses to talk.
	stored = agent.Credentials{CACert: out["caCert"].(string), ClientCert: out["clientCert"].(string), ClientKey: out["clientKey"].(string), Fingerprint: other["fingerprint"].(string)}
	if _, err := (agent.Client{}).Call(endpoint, "node.ping", map[string]any{}); err == nil {
		t.Error("a server with another certificate than the stored one was trusted")
	}
}

// A renewal while the listener runs: the same key and CA, a new certificate, and the panel accepts
// either fingerprint until the new one is shown.
func TestNodeRenew(t *testing.T) {
	old := nodesDir
	nodesDir = t.TempDir()
	defer func() { nodesDir = old }()
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	first, err := nodeSign(map[string]any{"name": "node-2", "csr": testCSR(t, key, nil), "ips": []any{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	for file, content := range map[string]string{
		"server.crt": first["serverCert"].(string), "ca.crt": first["caCert"].(string),
		"server.key": string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("OTONO_AGENT_TLS_CERT", filepath.Join(dir, "server.crt"))
	t.Setenv("OTONO_AGENT_TLS_KEY", filepath.Join(dir, "server.key"))
	t.Setenv("OTONO_AGENT_TLS_CA", filepath.Join(dir, "ca.crt"))
	port, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := port.Addr().String()
	port.Close()
	t.Setenv("OTONO_AGENT_TLS_ADDR", addr)
	go startAgentTLS()

	endpoint := "tls://" + addr
	stored := agent.Credentials{CACert: first["caCert"].(string), ClientCert: first["clientCert"].(string), ClientKey: first["clientKey"].(string), Fingerprint: first["fingerprint"].(string)}
	agent.SetCredentialResolver(func(string) (agent.Credentials, error) { return stored, nil })
	defer agent.SetCredentialResolver(nil)
	call := func(op string, payload map[string]any) (map[string]any, error) {
		return (agent.Client{}).Call(endpoint, op, payload)
	}
	for range 50 { // the listener starts beside this
		if _, err = call("node.ping", map[string]any{}); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	request, err := call("node.csr", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if request["fingerprint"] != first["fingerprint"] {
		t.Errorf("the server shows %v and says %v", first["fingerprint"], request["fingerprint"])
	}
	again, err := nodeSign(map[string]any{"name": "node-2", "csr": request["csr"], "ips": []any{"127.0.0.1"}, "renew": true})
	if err != nil {
		t.Fatal(err)
	}
	if again["caCert"] != first["caCert"] || again["fingerprint"] == first["fingerprint"] {
		t.Fatal("a renewal keeps the CA and makes a new certificate")
	}
	// Another CA's certificate for the same key is refused, and so is one for another key.
	stranger, _ := nodeSign(map[string]any{"name": "node-3", "csr": request["csr"], "ips": []any{"127.0.0.1"}})
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	wrongKey, _ := nodeSign(map[string]any{"name": "node-2", "csr": testCSR(t, otherKey, nil), "ips": []any{"127.0.0.1"}, "renew": true})
	for what, cert := range map[string]any{"another CA": stranger["serverCert"], "another key": wrongKey["serverCert"], "nothing": ""} {
		if _, err := call("node.cert", map[string]any{"cert": cert}); err == nil {
			t.Errorf("%s: taken", what)
		}
	}
	stored.ClientCert, stored.ClientKey = again["clientCert"].(string), again["clientKey"].(string)
	stored.Fingerprint = first["fingerprint"].(string) + "," + again["fingerprint"].(string)
	if _, err := call("node.cert", map[string]any{"cert": again["serverCert"]}); err != nil {
		t.Fatal(err)
	}
	stored.Fingerprint = again["fingerprint"].(string)
	if _, err := call("node.ping", map[string]any{}); err != nil {
		t.Errorf("the new certificate is not shown: %v", err)
	}
	stored.Fingerprint = first["fingerprint"].(string)
	if _, err := call("node.ping", map[string]any{}); err == nil {
		t.Error("the old certificate is still shown")
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "server.crt")); string(raw) != again["serverCert"] {
		t.Error("the new certificate is not on disk")
	}
	_ = os.Remove(filepath.Join(nodesDir, "node-2", "ca.key"))
	if _, err := nodeSign(map[string]any{"name": "node-2", "csr": request["csr"], "ips": []any{"127.0.0.1"}, "renew": true}); err == nil || !strings.Contains(err.Error(), "authority") {
		t.Errorf("without the CA's key: %v", err)
	}
}

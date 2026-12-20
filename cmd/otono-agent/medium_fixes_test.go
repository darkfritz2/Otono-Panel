package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A pair the web server refuses gives way to the one before it, or to none.
func TestReplaceCertPairUndo(t *testing.T) {
	old := siteSSLDir
	siteSSLDir = filepath.Join(t.TempDir(), "ssl")
	defer func() { siteSSLDir = old }()
	read := func() string {
		crt, _ := os.ReadFile(filepath.Join(siteSSLDir, "a.test.crt"))
		key, _ := os.ReadFile(filepath.Join(siteSSLDir, "a.test.key"))
		return string(crt) + "|" + string(key)
	}
	undo, err := replaceCertPair("a.test", []byte("crt1"), []byte("key1"))
	if err != nil || read() != "crt1|key1" {
		t.Fatalf("first pair: %v, %s", err, read())
	}
	undoSecond, err := replaceCertPair("a.test", []byte("crt2"), []byte("key2"))
	if err != nil || read() != "crt2|key2" {
		t.Fatalf("second pair: %v, %s", err, read())
	}
	if undoSecond(); read() != "crt1|key1" {
		t.Fatalf("after undo: %s", read())
	}
	if info, err := os.Stat(filepath.Join(siteSSLDir, "a.test.key")); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("key mode after undo: %v %v", info, err)
	}
	undo()
	if left, _ := os.ReadDir(siteSSLDir); len(left) != 0 {
		t.Fatalf("files left where there were none: %v", left)
	}
}

// What "httpd -t" lets through and the server then refuses is refused before it is written.
func TestCleanCertPairWeakKey(t *testing.T) {
	pairOf := func(bits int) tls.Certificate {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Skipf("no %d bit key here: %v", bits, err)
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "a.test"}, NotAfter: time.Now().Add(time.Hour), SignatureAlgorithm: x509.SHA256WithRSA}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	crt, key, err := cleanCertPair(pairOf(2048))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair(crt, key); err != nil {
		t.Fatalf("the cleaned pair does not load: %v", err)
	}
	broken := pairOf(2048)
	broken.Certificate = append(broken.Certificate, []byte("not a certificate"))
	if _, _, err := cleanCertPair(broken); err == nil {
		t.Fatal("a broken certificate in the chain was accepted")
	}
	if _, _, err := cleanCertPair(pairOf(1024)); err == nil {
		t.Fatal("a 1024 bit key was accepted")
	}
}

// One bad zone is named and the others are read; a link in the archive is not followed.
func TestReadArchiveZones(t *testing.T) {
	source := t.TempDir()
	zones := filepath.Join(source, "dnszones")
	if records, skipped := readArchiveZones(source); len(records) != 0 || len(skipped) != 0 {
		t.Fatalf("no folder: %v %v", records, skipped)
	}
	_ = os.Mkdir(zones, 0700)
	_ = os.WriteFile(filepath.Join(zones, "a.test.db"), []byte("$TTL 300\n@ IN A 192.0.2.1\nwww IN A 192.0.2.1\n"), 0600)
	secret := filepath.Join(source, "secret")
	_ = os.WriteFile(secret, []byte("@ IN A 192.0.2.9\n"), 0600)
	_ = os.Symlink(secret, filepath.Join(zones, "b.test.db"))
	records, skipped := readArchiveZones(source)
	if list, _ := records["a.test"].([]cpZoneRecord); len(list) != 2 {
		t.Fatalf("a.test: %#v", records)
	}
	if len(records) != 1 || len(skipped) != 1 || !strings.Contains(skipped[0], "b.test") {
		t.Fatalf("records %v, skipped %v", records, skipped)
	}
}

// Silent clients are dropped, and more than the allowed number from one address get no slot.
func TestAgentTLSHandshakeLimits(t *testing.T) {
	certPEM, keyPEM, err := selfSignedPEM([]string{"node.test"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	config := &tls.Config{Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13}
	go serveAgentTLS(listener, config, 2*time.Second, func(conn net.Conn) { _, _ = conn.Write([]byte("ok\n")); conn.Close() })
	dial := func() net.Conn {
		conn, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	closedWithin := func(conn net.Conn, d time.Duration) bool {
		_ = conn.SetReadDeadline(time.Now().Add(d))
		_, err := conn.Read(make([]byte, 1))
		netErr, timeout := err.(net.Error)
		return err != nil && !(timeout && netErr.Timeout())
	}
	silent := []net.Conn{}
	for range agentTLSWaitingPer {
		silent = append(silent, dial())
	}
	if !closedWithin(dial(), time.Second) {
		t.Fatal("a connection over the limit was kept")
	}
	for _, conn := range silent {
		if !closedWithin(conn, 4*time.Second) {
			t.Fatal("a silent connection outlived the handshake time")
		}
	}
	conn, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: pool, ServerName: "node.test"})
	if err != nil {
		t.Fatalf("a good client after the silent ones: %v", err)
	}
	defer conn.Close()
	if answer, _ := io.ReadAll(conn); string(answer) != "ok\n" {
		t.Fatalf("answer %q", answer)
	}
}

func TestTLSClientKey(t *testing.T) {
	for remote, want := range map[string]string{"192.0.2.1:5": "192.0.2.1", "[::ffff:192.0.2.1]:5": "192.0.2.1", "[2001:db8:0:1:2::3]:5": "2001:db8:0:1::/64"} {
		if got := tlsClientKey(remote); got != want {
			t.Errorf("%s: %s, want %s", remote, got, want)
		}
	}
}

// The source tree goes to root, the three state folders stay the panel's, a link is not followed.
func TestTakePanelFolder(t *testing.T) {
	owner, err := user.Lookup("otono")
	if os.Getuid() != 0 || err != nil {
		t.Skip("needs root and the user otono")
	}
	uid := atoiOr(owner.Uid)
	folder, outside := filepath.Join(t.TempDir(), "panel"), filepath.Join(t.TempDir(), "outside")
	_ = os.WriteFile(outside, nil, 0600)
	_ = os.Chown(outside, uid, 0)
	for _, dir := range []string{"deploy", "panel-tls", "state"} {
		_ = os.MkdirAll(filepath.Join(folder, dir), 0755)
	}
	for _, file := range []string{"deploy/install.sh", "panel-tls/key.pem", "recovery-admins.json"} {
		_ = os.WriteFile(filepath.Join(folder, file), nil, 0600)
		_ = os.Chmod(filepath.Join(folder, file), 0660)
	}
	_ = os.Symlink(outside, filepath.Join(folder, "deploy/link"))
	_ = filepath.Walk(folder, func(path string, _ os.FileInfo, _ error) error { return os.Lchown(path, uid, 0) })
	ownerOf := func(path string) int {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		return int(info.Sys().(*syscall.Stat_t).Uid)
	}
	if done, err := takePanelFolder(folder); done || err != nil || ownerOf(folder) != uid {
		t.Fatalf("taken while an older otonod still uses it: %v %v", done, err)
	}
	_ = os.WriteFile(filepath.Join(folder, "state/recovery-admins.json"), nil, 0600)
	_ = os.Lchown(filepath.Join(folder, "state/recovery-admins.json"), uid, 0)
	if done, err := takePanelFolder(folder); !done || err != nil {
		t.Fatalf("%v %v", done, err)
	}
	for path, want := range map[string]int{folder: 0, folder + "/deploy": 0, folder + "/deploy/install.sh": 0, folder + "/deploy/link": 0, outside: uid,
		folder + "/state": uid, folder + "/state/recovery-admins.json": uid, folder + "/panel-tls/key.pem": uid, folder + "/lsadmin-gate": uid} {
		if got := ownerOf(path); got != want {
			t.Errorf("%s belongs to %d, want %d", path, got, want)
		}
	}
	if info, err := os.Stat(filepath.Join(folder, "deploy/install.sh")); err != nil || info.Mode().Perm() != 0640 {
		t.Errorf("the panel's group may still write a script root runs: %v %v", info, err)
	}
	if fileExists(filepath.Join(folder, "recovery-admins.json")) {
		t.Error("the old copy of the password hashes is still there")
	}
	// Cut off half way: the next run finishes it.
	_ = os.Lchown(filepath.Join(folder, "deploy"), uid, 0)
	if _, err := takePanelFolder(folder); err != nil || ownerOf(filepath.Join(folder, "deploy")) != 0 {
		t.Errorf("a run that was cut off was not finished: %v", err)
	}
}

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestAdoptClean(t *testing.T) {
	staging := t.TempDir()
	top := filepath.Join(staging, "cpmove-zza")
	write := func(rel, data string) {
		t.Helper()
		p := filepath.Join(top, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	weak, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	weakDER, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &weak.PublicKey, weak)
	if err != nil {
		t.Fatal(err)
	}
	weakKey, _ := x509.MarshalECPrivateKey(weak)
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	write("ssl/good.test.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	write("ssl/good.test.key", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})))
	// A good certificate with a broken one after it: NGINX refuses the file, and then starts no site.
	write("ssl/chain.test.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))+string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")})))
	write("ssl/chain.test.key", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})))
	write("ssl/weak.test.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: weakDER})))
	write("ssl/weak.test.key", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: weakKey})))
	write("ssl/bad.test.crt", "not a certificate")
	write("ssl/bad.test.key", "x")
	write("homedir.restic", "{}")
	write("dns/good.test.zone", "$INCLUDE /etc/shadow")
	write("panel.json", "{}")
	write("homedir/a..b", "kept")
	write("homedir/app/x", "")
	if err := syscall.Mkfifo(filepath.Join(top, "homedir/app/fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/shadow", filepath.Join(top, "mysql.sql")); err != nil {
		t.Fatal(err)
	}
	if _, err := adoptClean(staging, "cpmove-zza"); err != nil {
		t.Fatal(err)
	}
	for rel, want := range map[string]bool{"ssl/good.test.crt": true, "ssl/good.test.key": true, "ssl/bad.test.crt": false,
		"ssl/chain.test.crt": false, "ssl/chain.test.key": false, "ssl/weak.test.crt": false, "homedir/app/fifo": false,
		"ssl/bad.test.key": false, "homedir.restic": false, "dns": false, "mysql.sql": false, "panel.json": true, "homedir/a..b": true, "mysql": true} {
		if _, err := os.Lstat(filepath.Join(top, rel)); (err == nil) != want {
			t.Errorf("%s: kept %v, want %v", rel, err == nil, want)
		}
	}
}

func TestOtonoSnapshotArchive(t *testing.T) {
	dir := t.TempDir()
	make := func(manifest string) string {
		t.Helper()
		root := filepath.Join(dir, "cpmove-zza")
		if err := os.MkdirAll(root, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "manifest.json"), []byte(manifest), 0600); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(dir, "a.tar.gz")
		if msg, err := exec.Command("tar", "-czf", out, "-C", dir, "cpmove-zza").CombinedOutput(); err != nil {
			t.Fatalf("tar: %s", msg)
		}
		return out
	}
	good := make(`{"format":"otono-backup","version":1,"account":"zza","domain":"Good.test"}`)
	if domain, ok := otonoSnapshotArchive(good, "zza"); !ok || domain != "good.test" {
		t.Fatalf("own archive: %q %v", domain, ok)
	}
	if _, ok := otonoSnapshotArchive(good, "zzb"); ok {
		t.Fatal("another account's archive accepted")
	}
	if _, ok := otonoSnapshotArchive(make(`{"format":"cpanel"}`), "zza"); ok {
		t.Fatal("foreign archive accepted")
	}
}

// The file of a backup's Archive button has no folder at the top: the list, inspect and restore know it.
func TestFlatSnapshotArchive(t *testing.T) {
	dir := t.TempDir()
	pack := func(name, manifest string, first ...string) string {
		t.Helper()
		src := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Join(src, "homedir", "public_html"), 0700); err != nil {
			t.Fatal(err)
		}
		for file, text := range map[string]string{"manifest.json": manifest, "panel.json": "{}", "homedir/public_html/index.html": "hello"} {
			if err := os.WriteFile(filepath.Join(src, file), []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
		}
		out := src + ".tar.gz"
		if msg, err := exec.Command("tar", append([]string{"-czf", out, "-C", src}, first...)...).CombinedOutput(); err != nil {
			t.Fatalf("tar: %s", msg)
		}
		return out
	}
	const good = `{"format":"otono-backup","version":1,"account":"zza","domain":"Good.test"}`
	for _, archive := range []string{pack("dot", good, "."), pack("restic", good, "homedir", "panel.json", "manifest.json"), pack("meta", good, "manifest.json", "homedir")} {
		if account, domain, ok := flatSnapshotArchive(archive); !ok || account != "zza" || domain != "good.test" {
			t.Errorf("%s: %q %q %v", archive, account, domain, ok)
		}
	}
	for name, archive := range map[string]string{
		"a home backup":      pack("home", `{"format":"otono-home-backup","version":1,"account":"zza"}`, "."),
		"root as account":    pack("path", `{"format":"otono-backup","version":1,"account":"../x"}`, "."),
		"a folder of a site": pack("other", good, "--transform", "s,^,site/,", "homedir", "manifest.json"),
	} {
		if _, _, ok := flatSnapshotArchive(archive); ok {
			t.Errorf("%s accepted", name)
		}
	}
	if err := adoptSizeOK(pack("size", good, "."), "", dir); err != nil {
		t.Error(err)
	}
}

// An edited archive must not reach another database account through a grant's user list.
func TestRestoreGrantOneAccount(t *testing.T) {
	none := func(string) (bool, error) { return false, nil }
	dbs := map[string]bool{"zza_x": true}
	for _, bad := range []string{
		"GRANT ALL PRIVILEGES ON `zza_x`.* TO `zza_x`@`localhost`, `root`@`localhost` IDENTIFIED BY 'x';",
		"GRANT ALL PRIVILEGES ON `zza_x`.* TO `zza_x`@`localhost` IDENTIFIED BY PASSWORD '*AA', `root`@`localhost`;",
		"GRANT ALL PRIVILEGES ON `zza_x`.* TO `zza_x`@`localhost` /*! , root@localhost */;",
	} {
		if kept, _, _ := filterRestoreGrants(bad, dbs, none); kept != "" {
			t.Errorf("kept %q", kept)
		}
	}
	ok := "GRANT USAGE ON *.* TO `zza_x`@`localhost` IDENTIFIED BY PASSWORD '*" + strings.Repeat("A", 40) + "';\n" +
		"GRANT SELECT, INSERT, CREATE TEMPORARY TABLES ON `zza\\_x`.* TO `zza_x`@`localhost` WITH GRANT OPTION;\n"
	if kept, users, _ := filterRestoreGrants(ok, dbs, none); strings.Count(kept, "GRANT ") != 3 || len(users) != 1 {
		t.Errorf("good grants dropped: %q", kept)
	}
}

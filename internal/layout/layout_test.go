package layout

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testPaths(t *testing.T) Paths {
	t.Helper()
	root := t.TempDir()
	return Paths{
		Etc:      root,
		Accounts: filepath.Join(root, "accounts"),
		Nodes:    filepath.Join(root, "nodes"),
		SSL:      filepath.Join(root, "ssl"),
		State:    filepath.Join(root, "state"),
		Backups:  filepath.Join(root, "backups"),
	}
}

func TestWriteAccountLayout(t *testing.T) {
	p := testPaths(t)
	err := p.WriteAccount(Account{
		Username: "acme", Domain: "acme.test", Home: "/home/acme",
		Status: "active", Package: "Starter", FeatureListID: 1,
		DiskMB: 10240, BandwidthMB: 204800, PHPVersion: "8.3",
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(p.Accounts, "acme")
	for _, name := range []string{"account.conf", "limits.conf", "domains.conf", "features.conf", "mail.conf", "databases.conf"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("%s missing: %v", name, err)
		}
	}
	values, err := ReadKV(filepath.Join(dir, "account.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if values["username"] != "acme" || values["status"] != "active" || values["home"] != "/home/acme" {
		t.Fatalf("unexpected account.conf: %#v", values)
	}
	if !strings.Contains(read(t, filepath.Join(dir, "limits.conf")), "disk_mb=10240") {
		t.Fatal("limits.conf does not contain disk quota")
	}
}

func TestWriteAccountRejectsTraversal(t *testing.T) {
	p := testPaths(t)
	for _, username := range []string{"../root", "Acme", "a", "acme/other"} {
		if err := p.WriteAccount(Account{Username: username, Domain: "a.test", Home: "/home/acme", Status: "active"}); err == nil {
			t.Fatalf("accepted unsafe username %q", username)
		}
	}
	if err := p.WriteAccount(Account{Username: "acme", Domain: "a.test", Home: "/etc", Status: "active"}); err == nil {
		t.Fatal("accepted home outside managed roots")
	}
}

func TestUpdateStatusAndDomain(t *testing.T) {
	p := testPaths(t)
	if err := p.WriteAccount(Account{Username: "acme", Domain: "acme.test", Home: "/home/acme", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	if err := p.UpdateStatus("acme", "suspended"); err != nil {
		t.Fatal(err)
	}
	values, _ := ReadKV(filepath.Join(p.Accounts, "acme", "account.conf"))
	if values["status"] != "suspended" {
		t.Fatalf("status = %q", values["status"])
	}
	if err := p.WriteDomain("acme", "shop.acme.test", "/home/acme/shop", "8.3", "nginx"); err != nil {
		t.Fatal(err)
	}
	values, _ = ReadKV(filepath.Join(p.Accounts, "acme", "site-shop.acme.test.conf"))
	if values["php_version"] != "8.3" || values["engine"] != "nginx" {
		t.Fatalf("unexpected site config: %#v", values)
	}
	if err := p.RemoveDomain("acme", "shop.acme.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(p.Accounts, "acme", "site-shop.acme.test.conf")); !os.IsNotExist(err) {
		t.Fatalf("site record still there: %v", err)
	}
	if err := p.RemoveAccount("../acme"); err == nil {
		t.Fatal("a name with a path was accepted")
	}
	if err := p.RemoveAccount("acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(p.Accounts, "acme")); !os.IsNotExist(err) {
		t.Fatalf("account folder still there: %v", err)
	}
}

func TestRenameAccount(t *testing.T) {
	p := testPaths(t)
	if err := p.WriteAccount(Account{Username: "acme", Domain: "acme.test", Home: "/home/acme", Status: "suspended"}); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteDomain("acme", "acme.test", "/home/acme/public_html", "8.3", "apache"); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second run is the one after a crash
		if err := p.Rename("acme", "shop", "/home/acme", "/home/shop"); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.UpdateDomain("shop", "shop.test"); err != nil {
		t.Fatal(err)
	}
	account, _ := ReadKV(filepath.Join(p.Accounts, "shop", "account.conf"))
	if account["username"] != "shop" || account["home"] != "/home/shop" || account["domain"] != "shop.test" || account["status"] != "suspended" {
		t.Errorf("account.conf: %v", account)
	}
	site := read(t, filepath.Join(p.Accounts, "shop", "site-acme.test.conf"))
	if strings.Contains(site, "/home/acme") || !strings.Contains(site, "/home/shop/public_html") {
		t.Errorf("site file: %s", site)
	}
	if _, err := os.Stat(filepath.Join(p.Accounts, "acme")); !os.IsNotExist(err) {
		t.Error("the old folder is still there")
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

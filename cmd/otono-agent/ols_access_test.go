package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseHtaccessAccess(t *testing.T) {
	cases := []struct {
		name, text string
		check      func(r htaccessRules) bool
	}{
		{"basic auth", "AuthType Basic\nAuthName \"Admin Area\"\nAuthUserFile /home/a/.htpasswd\nRequire valid-user\n",
			func(r htaccessRules) bool {
				return r.validUser && r.userFile == "/home/a/.htpasswd" && r.authName == "Admin Area" && len(r.problems) == 0
			}},
		{"users", "AuthType Basic\nAuthUserFile /home/a/p\nRequire user bob ann\n",
			func(r htaccessRules) bool { return strings.Join(r.users, ",") == "bob,ann" && len(r.problems) == 0 }},
		{"deny all 2.2", "Order deny,allow\nDeny from all\n", func(r htaccessRules) bool { return r.denyAll }},
		{"deny all 2.4", "Require all denied\n", func(r htaccessRules) bool { return r.denyAll }},
		{"both branches", "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n",
			func(r htaccessRules) bool { return r.denyAll && len(r.problems) == 0 }},
		{"allow some", "Order deny,allow\nDeny from all\nAllow from 10.1 192.0.2.7\n",
			func(r htaccessRules) bool { return strings.Join(r.allow, ",") == "10.1.0.0/16,192.0.2.7" && !r.denyAll }},
		{"require ip", "Require ip 203.0.113.0/24\n", func(r htaccessRules) bool { return r.allow[0] == "203.0.113.0/24" }},
		{"deny some", "Order allow,deny\nAllow from all\nDeny from 198.51.100.9\n",
			func(r htaccessRules) bool { return r.deny[0] == "198.51.100.9" && len(r.allow) == 0 }},
		{"files deny", "<Files \"wp-config.php\">\nOrder allow,deny\nDeny from all\n</Files>\n<FilesMatch \"\\.(ini|log)$\">\nRequire all denied\n</FilesMatch>\n",
			func(r htaccessRules) bool {
				return len(r.deniedFiles) == 2 && r.deniedFiles[0] == `/wp-config\.php(/|$)` && !r.denyAll && len(r.problems) == 0
			}},
		{"host name", "Deny from all\nAllow from example.com\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"group", "AuthType Basic\nAuthGroupFile /x\nRequire group admins\n", func(r htaccessRules) bool { return len(r.problems) == 2 }},
		{"satisfy any", "Require valid-user\nSatisfy any\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"limit", "<Limit GET>\nRequire all denied\n</Limit>\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"digest", "AuthType Digest\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"mutual-failure", "Order mutual-failure\nAllow from 1.2.3.4\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"mixed", "Require all granted\nDeny from 1.2.3.4\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"rewrite only", "RewriteEngine On\nRewriteRule ^x$ y [L]\n", func(r htaccessRules) bool { return !r.hasAuthz && len(r.problems) == 0 }},
	}
	for _, c := range cases {
		if r := parseHtaccessAccess(c.text); !c.check(r) {
			t.Errorf("%s: %+v", c.name, r)
		}
	}
}

func TestApacheAddress(t *testing.T) {
	for in, want := range map[string]string{"10": "10.0.0.0/8", "10.": "10.0.0.0/8", "192.168.1": "192.168.1.0/24", "1.2.3.4": "1.2.3.4",
		"2001:db8::/32": "2001:db8::/32", "example.com": "", "10.01": "", "env=x": ""} {
		if got := apacheAddress(in); got != want {
			t.Errorf("apacheAddress(%q) = %q, want %q", in, got, want)
		}
	}
}

// A protected folder becomes a realm and a context; a missing password file or a rule
// OpenLiteSpeed cannot apply denies the folder to everyone; a sub-folder keeps the password.
func TestOLSAccessScan(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "public_html")
	write := func(rel, text string) {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("admin/.htpasswd", "bob:$apr1$x$y\n")
	write("admin/.htaccess", "AuthType Basic\nAuthName \"Admin\"\nAuthUserFile "+filepath.Join(root, "admin/.htpasswd")+"\nRequire valid-user\n")
	write("admin/sub/.htaccess", "RewriteEngine On\n<Files secret.txt>\nRequire all denied\n</Files>\n")
	write("old/.htaccess", "AuthType Basic\nAuthUserFile "+filepath.Join(root, "missing")+"\nRequire valid-user\n")
	write("odd/.htaccess", "Require host example.com\n")
	write("open/.htaccess", "RewriteEngine On\n")
	write("vendor/.htaccess", "Deny from all\n")
	write("bad name/x/.htaccess", "Require all denied\n")
	folders, problems := olsAccessScan(root, home)
	if len(problems) != 2 || !strings.Contains(strings.Join(problems, "|"), "Require host") || !strings.Contains(strings.Join(problems, "|"), "folder name") {
		t.Fatalf("problems = %v", problems)
	}
	contexts, rewrites := olsAccessBlocks(olsSite{Domain: "a.test"}, folders, true)
	for _, want := range []string{
		"realm otono-auth-1 {\n  userDB  {\n    location              " + filepath.Join(root, "admin/.htpasswd"),
		"context /admin/ {\n  location                " + filepath.Join(root, "admin") + "/\n  allowBrowse             1\n  realm                   otono-auth-1\n  authName                Admin\n  required                valid-user\n",
		"context /admin/sub/ {", // keeps the parent's password
		"context /old/ {\n  location                " + filepath.Join(root, "old") + "/\n  allowBrowse             1\n  accessControl  {\n    deny                  ALL\n",
		"context /odd/ {\n  location                " + filepath.Join(root, "odd") + "/\n  allowBrowse             1\n  accessControl  {\n    deny                  ALL\n",
	} {
		if !strings.Contains(contexts, want) {
			t.Errorf("contexts lack:\n%s\n--- got:\n%s", want, contexts)
		}
	}
	if !strings.Contains(contexts, "context /vendor/ {") || strings.Contains(contexts, "bad name") || !strings.Contains(contexts, "context / {\n  location                "+root+"/\n  allowBrowse             1\n  accessControl  {\n    deny                  ALL") {
		t.Errorf("vendor/ or the unsafe folder (closed via its parent, the root):\n%s", contexts)
	}
	// Behind a proxy, IP rules close the folder.
	if c, _ := olsAccessBlocks(olsSite{}, []olsFolderAccess{{uri: "/ip/", dir: root + "/ip", rules: htaccessRules{allow: []string{"10.0.0.0/8"}}}}, false); !strings.Contains(c, "deny                  ALL") || strings.Contains(c, "10.0.0.0") {
		t.Errorf("behind a proxy:\n%s", c)
	}
	if strings.Contains(contexts, "/open/") || strings.Count(contexts, "realm otono-auth") != 1 {
		t.Errorf("contexts:\n%s", contexts)
	}
	sub := contexts[strings.Index(contexts, "context /admin/sub/"):]
	if !strings.Contains(sub[:strings.Index(sub, "}\n\n")], "required                valid-user") {
		t.Errorf("sub-folder lost the password:\n%s", sub)
	}
	if !strings.Contains(rewrites, "RewriteCond %{REQUEST_URI} ^/admin/sub/\nRewriteCond %{REQUEST_URI} /secret\\.txt(/|$)\nRewriteRule .* - [F,L]\n") {
		t.Errorf("rewrites:\n%s", rewrites)
	}
	// Replacing the blocks in a vhost leaves the rest alone.
	conf := "a\n" + olsFilesBegin + "\nold\n" + olsFilesEnd + "\nb\n" + olsAccessBegin + "\nold\n" + olsAccessEnd + "\nc\n"
	got := olsWithAccess(conf, olsAccessBegin+"\nNEW\n"+olsAccessEnd+"\n", olsFilesBegin+"\nNEWF\n"+olsFilesEnd+"\n")
	if got != "a\n"+olsFilesBegin+"\nNEWF\n"+olsFilesEnd+"\nb\n"+olsAccessBegin+"\nNEW\n"+olsAccessEnd+"\nc\n" {
		t.Errorf("olsWithAccess:\n%s", got)
	}
}

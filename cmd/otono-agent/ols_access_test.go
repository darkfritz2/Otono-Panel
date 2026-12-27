package main

import (
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"otonopanel/v3/internal/phprt"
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
				return len(r.files) == 2 && r.files[0] == fileRule{`(?:(?<=/)wp-config\.php(?=/|$))`, false, byAllow} && !r.denyAll && len(r.problems) == 0
			}},
		{"files open", "Deny from all\n<FilesMatch \"^a\\.css$\">\n<IfModule !mod_authz_core.c>\nAllow from all\n</IfModule>\n<IfModule mod_authz_core.c>\nRequire all granted\n</IfModule>\n</FilesMatch>\n",
			func(r htaccessRules) bool {
				return r.denyAll && len(r.files) == 1 && r.files[0] == fileRule{`(?:(?<=/)a\.css(?=/|$))`, true, byRequire} && len(r.problems) == 0
			}},
		{"files both", "<Files a>\nAllow from all\nDeny from all\n</Files>\n", func(r htaccessRules) bool { return len(r.problems) == 1 && len(r.files) == 0 }},
		{"files order only", "<Files a>\nOrder allow,deny\n</Files>\n", func(r htaccessRules) bool { return len(r.files) == 1 && !r.files[0].open }},
		{"files unloaded allow", "<Files a>\n<IfModule !mod_authz_core.c>\nAllow from all\n</IfModule>\n</Files>\n", func(r htaccessRules) bool { return len(r.files) == 0 }},
		{"files old deny", "<Files a>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n</Files>\n", func(r htaccessRules) bool { return len(r.files) == 1 && !r.files[0].open }},
		{"files maybe denied", "<Files a>\nAllow from all\n<IfVersion >= 2.4.10>\nRequire all denied\n</IfVersion>\n</Files>\n", func(r htaccessRules) bool { return len(r.files) == 1 && !r.files[0].open }},
		{"allow in an unknown module", "Order allow,deny\n<IfModule mod_php5.c>\nAllow from all\n</IfModule>\n", func(r htaccessRules) bool { return r.denyAll }},
		{"maybe some", "<IfVersion >= 2.4.10>\nOrder allow,deny\nAllow from 10.0.0.1\n</IfVersion>\n", func(r htaccessRules) bool { return len(r.problems) == 2 }},
		{"maybe nobody", "<IfVersion >= 2.4.10>\nOrder allow,deny\n</IfVersion>\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"maybe everyone", "<IfVersion < 2.4.10>\nOrder allow,deny\nAllow from all\n</IfVersion>\n", func(r htaccessRules) bool { return len(r.problems) == 0 && !r.hasAuthz }},
		{"skipped some", "<IfModule !mod_authz_core.c>\nOrder allow,deny\nAllow from 10.0.0.1\n</IfModule>\n", func(r htaccessRules) bool { return len(r.problems) == 0 }},
		{"files maybe nobody", "<Files a>\n<IfVersion >= 2.4.10>\nOrder allow,deny\n</IfVersion>\n</Files>\n", func(r htaccessRules) bool { return len(r.files) == 1 && !r.files[0].open }},
		{"order only", "Order allow,deny\n", func(r htaccessRules) bool { return r.denyAll }},
		{"order only, open", "Order deny,allow\n", func(r htaccessRules) bool { return r.hasAuthz && !r.denyAll }},
		{"order and require", "Order allow,deny\nRequire all granted\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"skipped grant", "<IfVersion < 2.4.10>\nAllow from all\n</IfVersion>\n<IfVersion >= 2.4.10>\nRequire all granted\n</IfVersion>\n",
			func(r htaccessRules) bool { return !r.hasAuthz }},
		{"Magento, denied", "<IfVersion < 2.4>\norder allow,deny\ndeny from all\n</IfVersion>\n<IfVersion >= 2.4>\nRequire all denied\n</IfVersion>\n",
			func(r htaccessRules) bool { return r.denyAll && len(r.problems) == 0 }},
		{"Magento, open", "<IfVersion < 2.4>\nOrder deny,allow\nDeny from all\n</IfVersion>\n<IfVersion >= 2.4>\nRequire all granted\n</IfVersion>\n",
			func(r htaccessRules) bool { return r.hasAuthz && !r.denyAll && len(r.problems) == 0 }},
		{"old Apache only", "<IfVersion < 2.4>\nOrder allow,deny\nAllow from 10.0.0.1\n</IfVersion>\n", func(r htaccessRules) bool { return len(r.problems) == 0 }},
		{"version, everyone in files", "Require all denied\n<Files a>\n<IfVersion >= 2.4>\nRequire all granted\n</IfVersion>\n</Files>\n", func(r htaccessRules) bool { return len(r.files) == 1 && r.files[0].open }},
		{"host name", "Deny from all\nAllow from example.com\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"group", "AuthType Basic\nAuthGroupFile /x\nRequire group admins\n", func(r htaccessRules) bool { return len(r.problems) == 2 }},
		{"satisfy any", "Require valid-user\nSatisfy any\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"satisfy any, everyone", "Require valid-user\nSatisfy any\nOrder allow,deny\nAllow from all\n", func(r htaccessRules) bool { return r.open && !r.validUser && len(r.problems) == 0 }},
		{"satisfy any, password only", "Require valid-user\nSatisfy any\nDeny from all\n", func(r htaccessRules) bool { return r.validUser && !r.denyAll && len(r.problems) == 0 }},
		{"satisfy any, address or password", "Require valid-user\nSatisfy any\nOrder deny,allow\nDeny from all\nAllow from 10.0.0.1\n", func(r htaccessRules) bool { return len(r.problems) > 0 }},
		{"satisfy any, maybe", "<IfVersion >= 2.4.10>\nSatisfy any\n</IfVersion>\nAllow from all\n", func(r htaccessRules) bool { return len(r.problems) > 0 }},
		{"the panel's IP blocker", "<IfModule mod_authz_core.c>\n  <RequireAll>\n    Require all granted\n    Require not ip 192.0.2.7 10.0\n  </RequireAll>\n</IfModule>\n",
			func(r htaccessRules) bool {
				return strings.Join(r.deny, ",") == "192.0.2.7,10.0.0.0/16" && !r.denyAll && len(r.problems) == 0
			}},
		{"password and address", "<RequireAll>\nRequire valid-user\nRequire ip 10.0.0.1\n</RequireAll>\n", func(r htaccessRules) bool { return r.validUser && r.allow[0] == "10.0.0.1" && len(r.problems) == 0 }},
		{"all of nothing", "<RequireAll>\nRequire not ip 10.0.0.1\n</RequireAll>\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"all, two address lines", "<RequireAll>\nRequire ip 10.0.0.1\nRequire ip 10.0.0.2\n</RequireAll>\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"all, with env", "<RequireAll>\nRequire all granted\nRequire not env bot\n</RequireAll>\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"all beside a line", "Require all granted\n<RequireAll>\nRequire ip 10.0.0.1\n</RequireAll>\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"all, not closed", "<RequireAll>\nRequire all denied\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"all, closing tag mistyped", "<RequireAll>\nRequire valid-user\n</RequireAll\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"files, not closed", "<Files secret.txt>\nRequire all denied\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"any inside all", "<RequireAll>\n<RequireAny>\nRequire ip 10.0.0.1\n</RequireAny>\n</RequireAll>\n", func(r htaccessRules) bool { return len(r.problems) > 0 }},
		{"all, maybe", "<IfVersion >= 2.4.10>\n<RequireAll>\nRequire all granted\n</RequireAll>\n</IfVersion>\n", func(r htaccessRules) bool { return len(r.problems) > 0 }},
		{"local", "Require local\n", func(r htaccessRules) bool {
			return strings.Join(r.allow, ",") == "127.0.0.0/8,::1" && len(r.problems) == 0
		}},
		{"not local", "<RequireAll>\nRequire all granted\nRequire not local\n</RequireAll>\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"any", "<RequireAny>\nRequire ip 10.0.0.1\nRequire local\n</RequireAny>\n", func(r htaccessRules) bool {
			return strings.Join(r.allow, ",") == "10.0.0.1,127.0.0.0/8,::1" && len(r.problems) == 0
		}},
		{"any around all", "<RequireAny>\n<RequireAll>\nRequire valid-user\nRequire ip 10.0.0.1\n</RequireAll>\n</RequireAny>\n", func(r htaccessRules) bool { return r.validUser && r.allow[0] == "10.0.0.1" && len(r.problems) == 0 }},
		{"any, address or password", "<RequireAny>\nRequire valid-user\nRequire ip 10.0.0.1\n</RequireAny>\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"any, all or a line", "<RequireAny>\nRequire ip 10.0.0.2\n<RequireAll>\nRequire ip 10.0.0.1\n</RequireAll>\n</RequireAny>\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"any, with a host", "<RequireAny>\nRequire ip 10.0.0.1\nRequire host a.example\n</RequireAny>\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"any of nothing", "<RequireAny>\n</RequireAny>\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"any, not closed", "<RequireAny>\nRequire ip 10.0.0.1\n", func(r htaccessRules) bool { return len(r.problems) == 1 }},
		{"any, maybe", "<IfVersion >= 2.4.10>\n<RequireAny>\nRequire all granted\n</RequireAny>\n</IfVersion>\n", func(r htaccessRules) bool { return len(r.problems) > 0 }},
		{"any in files", "<Files a>\n<RequireAny>\nRequire all granted\n</RequireAny>\n</Files>\n", func(r htaccessRules) bool { return len(r.problems) > 0 }},
		{"none", "<RequireNone>\nRequire ip 10.0.0.1\n</RequireNone>\n", func(r htaccessRules) bool { return len(r.problems) > 0 }},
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
	write("bad 'name/pw/.htaccess", "Require ip 192.0.2.1\n")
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
	if !strings.Contains(contexts, "context /vendor/ {") || strings.Contains(contexts, "context /bad") || strings.Contains(contexts, "context / {") {
		t.Errorf("vendor/ or the unsafe folders:\n%s", contexts)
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
	if !strings.Contains(rewrites, "RewriteCond %{REQUEST_URI} ^/admin/sub/\nRewriteCond %{REQUEST_URI} (?:(?<=/)secret\\.txt(?=/|$))\nRewriteRule .* - [F,L]\n") {
		t.Errorf("rewrites:\n%s", rewrites)
	}
	for _, want := range []string{"^/bad[^/]+name/x/", "^/bad[^/]+name/pw/"} {
		if !strings.Contains(rewrites, "RewriteCond %{REQUEST_URI} "+want+"\nRewriteRule .* - [F,L]\n") {
			t.Errorf("%s is not closed:\n%s", want, rewrites)
		}
	}
	// Replacing the blocks in a vhost leaves the rest alone.
	conf := "a\n" + olsFilesBegin + "\nold\n" + olsFilesEnd + "\nb\n" + olsAccessBegin + "\nold\n" + olsAccessEnd + "\nc\n"
	got := olsWithAccess(conf, [3]string{olsAccessBegin + "\nNEW\n" + olsAccessEnd + "\n", olsFilesBegin + "\nNEWF\n" + olsFilesEnd + "\n"})
	if got != "a\n"+olsFilesBegin+"\nNEWF\n"+olsFilesEnd+"\nb\n"+olsAccessBegin+"\nNEW\n"+olsAccessEnd+"\nc\n" {
		t.Errorf("olsWithAccess:\n%s", got)
	}
}

// olsDenies reads the generated rewrite rules as OpenLiteSpeed does: every condition of a rule must hold.
// grep -P is PCRE, which Go's regexp is not.
func olsDenies(t *testing.T, rewrites, uri string) bool {
	match := true
	for _, line := range strings.Split(rewrites, "\n") {
		if cond, ok := strings.CutPrefix(line, "RewriteCond %{REQUEST_URI} "); ok {
			re, not := strings.CutPrefix(cond, "!")
			match = match && pcre(t, re, uri) != not
		} else if strings.HasPrefix(line, "RewriteRule") {
			if match {
				return true
			}
			match = true
		}
	}
	return false
}

func pcre(t *testing.T, re, uri string) bool {
	cmd := exec.Command("grep", "-qP", "-e", re)
	cmd.Stdin = strings.NewReader(uri + "\n")
	err := cmd.Run()
	if err != nil && cmd.ProcessState.ExitCode() != 1 {
		t.Fatalf("grep -P %q: %v", re, err)
	}
	return err == nil
}

// Patterns name the same files as Apache's search in the file's name.
func TestFilesRegexp(t *testing.T) {
	for _, c := range []struct {
		kind, arg, uri string
		want           bool
	}{
		{"filesmatch", `\.(inc|module)$|^(\..*|composer\.json)$`, "/composer.json", true},
		{"filesmatch", `\.(inc|module)$|^(\..*|composer\.json)$`, "/a/x.inc", true},
		{"filesmatch", `\.(inc|module)$|^(\..*|composer\.json)$`, "/a/xcomposer.json", false},
		{"filesmatch", `(?i)^wp-config\.php$`, "/WP-config.php/x", true},
		{"filesmatch", `(^#.*#|\.(bak|sw[op]))$`, "/a.bak", true},
		{"filesmatch", `^logo.*\.png$`, "/logos/secret.png", false},
		{"filesmatch", `^[^.]+\.png$`, "/a/b.png", true},
		{"filesmatch", `^[^-_]+\.sql$`, "/a/BACKUP2024.sql", true}, {"filesmatch", `^[^-+]\.sql$`, "/a.sql", true}, {"filesmatch", `^[^-+]\.sql$`, "/-.sql", false},
		{"files", "*.p?p", "/a/x.php", true}, {"files", "*.p?p", "/a.php5", false}, {"files", "a.b", "/axb", false},
		{"files", `~ "^\.ht`, "/x/.htpasswd", true},
		{"filesmatch", `\.(engine|inc|install|make|module|profile|po|sh|.*sql|theme|twig|tpl(\.php)?|xtmpl|yml)(~|\.sw[op]|\.bak|\.orig|\.save)?$|^(\.(?!well-known).*|Entries.*|Repository|Root|Tag|Template|composer\.(json|lock)|web\.config|yarn\.lock|package(-lock)?\.json)$|^#.*#$|\.php(~|\.sw[op]|\.bak|\.orig|\.save)$`, "/.env", true},
		{"filesmatch", `\.(engine|inc|install|make|module|profile|po|sh|.*sql|theme|twig|tpl(\.php)?|xtmpl|yml)(~|\.sw[op]|\.bak|\.orig|\.save)?$|^(\.(?!well-known).*|Entries.*|Repository|Root|Tag|Template|composer\.(json|lock)|web\.config|yarn\.lock|package(-lock)?\.json)$|^#.*#$|\.php(~|\.sw[op]|\.bak|\.orig|\.save)$`, "/.well-known/acme-challenge/x", false},
		{"filesmatch", `\.(engine|inc|install|make|module|profile|po|sh|.*sql|theme|twig|tpl(\.php)?|xtmpl|yml)(~|\.sw[op]|\.bak|\.orig|\.save)?$|^(\.(?!well-known).*|Entries.*|Repository|Root|Tag|Template|composer\.(json|lock)|web\.config|yarn\.lock|package(-lock)?\.json)$|^#.*#$|\.php(~|\.sw[op]|\.bak|\.orig|\.save)$`, "/core/x.module", true},
		{"filesmatch", `\.(engine|inc|install|make|module|profile|po|sh|.*sql|theme|twig|tpl(\.php)?|xtmpl|yml)(~|\.sw[op]|\.bak|\.orig|\.save)?$|^(\.(?!well-known).*|Entries.*|Repository|Root|Tag|Template|composer\.(json|lock)|web\.config|yarn\.lock|package(-lock)?\.json)$|^#.*#$|\.php(~|\.sw[op]|\.bak|\.orig|\.save)$`, "/index.php", false},
		{"filesmatch", `\.(engine|inc|install|make|module|profile|po|sh|.*sql|theme|twig|tpl(\.php)?|xtmpl|yml)(~|\.sw[op]|\.bak|\.orig|\.save)?$|^(\.(?!well-known).*|Entries.*|Repository|Root|Tag|Template|composer\.(json|lock)|web\.config|yarn\.lock|package(-lock)?\.json)$|^#.*#$|\.php(~|\.sw[op]|\.bak|\.orig|\.save)$`, "/a/.git/config", true},
		{"filesmatch", `\.(engine|inc|install|make|module|profile|po|sh|.*sql|theme|twig|tpl(\.php)?|xtmpl|yml)(~|\.sw[op]|\.bak|\.orig|\.save)?$|^(\.(?!well-known).*|Entries.*|Repository|Root|Tag|Template|composer\.(json|lock)|web\.config|yarn\.lock|package(-lock)?\.json)$|^#.*#$|\.php(~|\.sw[op]|\.bak|\.orig|\.save)$`, "/composer.json", true},
		{"filesmatch", `(?i)((\.tpl|\.twig|\.ini|\.log|(?<!robots)\.txt))`, "/robots.txt", false},
		{"filesmatch", `(?i)((\.tpl|\.twig|\.ini|\.log|(?<!robots)\.txt))`, "/a/readme.TXT", true},
		{"filesmatch", `^[0-9a-f]{40}(_small)?$`, "/upload/ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12", true},
		{"filesmatch", `^[0-9a-f]{40}(_small)?$`, "/upload/ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12_small", true},
		{"filesmatch", `^[0-9a-f]{40}(_small)?$`, "/upload/ab12ab12ab12ab12ab12ab12ab12ab12ab12ab120", false},
		{"filesmatch", `^(?!index).*$`, "/wp-content/index.html", false},
		{"filesmatch", `^(?!index).*$`, "/wp-content/other.html", true},
		{"filesmatch", `^(?!index).*$`, "/wp-content/other.php/index.html", true},
		{"filesmatch", `^a{1,3}\.b{2,}$`, "/aa.bbb", true},
		{"filesmatch", `^a{1,3}\.b{2,}$`, "/aaaa.bb", false},
		{"filesmatch", `^a{1,3}\.b{2,}$`, "/a.b", false},
	} {
		re := filesRegexp(c.kind, c.arg)
		if re == "" || pcre(t, re, c.uri) != c.want {
			t.Errorf("%s %s = %q on %s, want %v", c.kind, c.arg, re, c.uri, c.want)
		}
	}
	for _, arg := range []string{`\Qa`, `\Aa`, `a\z`, `(a`, `(a)\1`, `[[:alpha:]]`, `a/b`, `\S+`, "a b", `(ab){2}`, `a{3}?`, `a{3,2}`, `a{2`, `a}`, `(?<!a*)b`, `(?<!a|bc)b`, `(?>a)b`, `a<b`} {
		if re := filesRegexp("filesmatch", arg); re != "" {
			t.Errorf("%s = %q, want a refusal", arg, re)
		}
	}
	if re := filesRegexp("files", "[!a].php"); re != "" {
		t.Errorf("a class in a name: %q", re)
	}
}

// One module's "everyone" does not lift the other's denial, in a file or in a folder above; a huge
// .htaccess closes the site instead of filling the memory.
func TestOLSAccessKinds(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "public_html")
	big := strings.Repeat("<Files a>\nDeny from all\n</Files>\n", 5000) + strings.Repeat("<Files b>\nAllow from all\n</Files>\n", 5000)
	for rel, text := range map[string]string{
		"site/a/.htaccess":        "Require all denied\n<Files readme.txt>\nAllow from all\n</Files>\n<Files ok.txt>\nRequire all granted\n</Files>\n",
		"site/a/sub/.htaccess":    "Allow from all\n",
		"site/a/open/.htaccess":   "Require all granted\n",
		"site/b/.htaccess":        "Deny from all\n<Files ok.txt>\nAllow from all\n</Files>\n",
		"site/b/c/.htaccess":      "Require all denied\n<Files x.txt>\nRequire all granted\n</Files>\n",
		"site/p/.htaccess":        "Require all denied\n",
		"site/p/public/.htaccess": "<FilesMatch \"^.*\\.jpg$|^.*\\.txt$\">\nRequire all granted\n</FilesMatch>\n",
		"big/.htaccess":           big,
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, rel)), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, rel), []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
	}
	folders, problems := olsAccessScan(filepath.Join(root, "site"), home)
	if len(problems) != 0 {
		t.Fatalf("problems: %q", problems)
	}
	contexts, rewrites := olsAccessBlocks(olsSite{Domain: "a.test"}, folders, true)
	for uri, denied := range map[string]bool{
		"/a/readme.txt": true, "/a/ok.txt": false, "/a/sub/x.txt": true, "/a/open/x.txt": false,
		"/b/ok.txt": false, "/b/y.txt": true, "/b/c/x.txt": true, "/b/c/ok.txt": true,
		"/p/secret.txt": true, "/p/public/x.txt": false, "/p/public/y/x.txt": false, "/p/public/x.php": true,
	} {
		// A folder without open files has a plain context and no rewrite rule.
		byContext := strings.HasPrefix(uri, "/b/c/") && strings.Contains(contexts, "context /b/c/ {\n")
		if !byContext && olsDenies(t, rewrites, uri) != denied {
			t.Errorf("%s: denied = %v\n%s", uri, !denied, rewrites)
		}
		for _, m := range regexp.MustCompile(`(?m)^context exp:(.*) \{$`).FindAllStringSubmatch(contexts, -1) {
			byContext = byContext || pcre(t, m[1], uri)
		}
		if byContext != denied {
			t.Errorf("%s: denied by a context = %v\n%s", uri, byContext, contexts)
		}
	}
	folders, problems = olsAccessScan(filepath.Join(root, "big"), home)
	if len(problems) != 1 {
		t.Errorf("a huge .htaccess: %q", problems)
	}
	contexts, rewrites = olsAccessBlocks(olsSite{Domain: "a.test", Root: root}, folders, true)
	if len(contexts)+len(rewrites) > 100000 || !strings.Contains(contexts, "context / {") {
		t.Errorf("a huge .htaccess: %d bytes", len(contexts)+len(rewrites))
	}
	// The size cap: long folder names with many open files.
	rules := htaccessRules{denyAll: true, kind: byAllow}
	for range 1500 {
		rules.files = append(rules.files, fileRule{"a", false, byAllow}, fileRule{"b", true, byAllow})
	}
	contexts, rewrites = olsAccessBlocks(olsSite{Domain: "a.test", Root: root}, []olsFolderAccess{{uri: "/" + strings.Repeat("x/", 1500), dir: root, rules: rules}}, true)
	if len(contexts)+len(rewrites) > 1000 || !strings.Contains(contexts, "context / {") {
		t.Errorf("too much config: %d bytes", len(contexts)+len(rewrites))
	}
}

// mod_version compares with patch level 0 when the section names none.
func TestApacheVersion(t *testing.T) {
	for condition, want := range map[string][2]bool{">= 2.4": {true, true}, "< 2.4": {false, true}, ">2.2": {true, true}, "<= 2.4": {false, true}, "2.4": {false, true},
		"< 2.6": {true, true}, ">= 2.4.10": {false, false}, "!>= 2.4": {false, false}, "/^2/": {false, false}, "~ 2.4": {false, false}} {
		if read, known := apacheVersion(condition); read != want[0] || known != want[1] {
			t.Errorf("%s: read %v, known %v", condition, read, known)
		}
	}
}

// Files that a <Files> block opens in a closed folder (Akismet's own .htaccess) stay open, and nothing else.
func TestOLSOpenFiles(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "public_html")
	for rel, text := range map[string]string{
		".htaccess":                          "<FilesMatch \"\\.(php|png)$\">\nRequire all denied\n</FilesMatch>\n<Files index.php>\nRequire all granted\n</Files>\n",
		"p/akismet/.htaccess":                "Require all denied\n<FilesMatch \"^(form\\.js|logo@2x\\.png|.*\\.css)$\">\nRequire all granted\n</FilesMatch>\n",
		"p/akismet/open/.htaccess":           "Require all granted\n",
		"p/akismet/pw/.htaccess":             "Require ip 192.0.2.1\n",
		"p/akismet/pw/files/.htaccess":       "Deny from all\n",
		"p/akismet/inherit/.htaccess":        "<Files x.js>\nRequire all denied\n</Files>\n",
		"My App v1 (new)/vendor/.htaccess":   "Deny from all\n",
		"My App v1 (new)/akismet2/.htaccess": "Deny from all\n<Files a.js>\nAllow from all\n</Files>\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, rel)), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, rel), []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
	}
	folders, problems := olsAccessScan(root, home)
	if len(problems) != 0 {
		t.Fatalf("problems: %q", problems)
	}
	contexts, rewrites := olsAccessBlocks(olsSite{Domain: "a.test"}, folders, true)
	for uri, denied := range map[string]bool{
		"/index.php": false, "/a.php": true, "/a.php/index.php": true, "/sub/index.php": false, "/a.txt": false,
		"/p/akismet/": true, "/p/akismet/akismet.php": true, "/p/akismet/readme.txt": true,
		"/p/akismet/form.js": false, "/p/akismet/_inc/form.js": false, "/p/akismet/_inc/logo@2x.png": false, "/p/akismet/_inc/x.css": false,
		"/p/akismet/akismet.php/form.js": true, "/p/akismet/akismet.php/x.css": true, "/p/akismet/xform.js": true, "/p/akismet/form.js.php": true,
		"/p/akismet2/a.txt": false, "/p/form.txt": false, "/p/logo@2x.png": true,
		"/p/akismet/open/a.txt": false, "/p/akismet/pw/a.txt": false,
		"/p/akismet/inherit/a.txt": true, "/p/akismet/inherit/form.js": false, "/p/akismet/inherit/x.js": true,
		"/My App v1 (new)/vendor/a.txt": true, "/My%20App%20v1%20(new)/vendor/a.txt": true, "/My App v1 (new)/a.txt": false,
		"/My App v1 (new)/akismet2/b.js": true,
	} {
		if olsDenies(t, rewrites, uri) != denied {
			t.Errorf("%s: denied = %v\n%s", uri, !denied, rewrites)
		}
	}
	// Each deny rewrite has its context.
	if n := strings.Count(rewrites, "[F,L]"); n == 0 || strings.Count(contexts, "context exp:^(?=(?:^/") != n {
		t.Errorf("%d deny rewrites, contexts:\n%s", n, contexts)
	}
	for uri, want := range map[string]bool{"/p/akismet/": false, "/p/akismet/pw/": true, "/": false} {
		if strings.Contains(contexts, "context "+uri+" {") != want {
			t.Errorf("context %s: want %v\n%s", uri, want, contexts)
		}
	}
	// In a folder with a password such a block cannot be kept: refused, and the folder is closed.
	if err := os.WriteFile(filepath.Join(root, "p/akismet/pw/.htaccess"), []byte("Require ip 192.0.2.1\n<Files a>\nRequire all granted\n</Files>\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if folders, problems = olsAccessScan(root, home); len(problems) != 1 {
		t.Errorf("open file in a restricted folder: %q", problems)
	}
	if contexts, _ = olsAccessBlocks(olsSite{Domain: "a.test"}, folders, true); strings.Contains(contexts, "192.0.2.1") {
		t.Errorf("that folder is not closed:\n%s", contexts)
	}
}

// A PHP version without lsphp goes to the site's PHP-FPM pool, and no lsphp is started for it.
func TestOLSVhostFPM(t *testing.T) {
	rt, _ := phprt.Get("7.4", phprt.FPM)
	conf := olsVhostConf(olsSite{Domain: "a.test", User: "nobody", Root: "/home/a/public_html", Safe: "a_test", Children: 5, FPMSocket: "/run/php-fpm/otono-a-a_test-74.sock"}, &rt)
	for _, want := range []string{"  type                    fcgi\n  address                 uds://run/php-fpm/otono-a-a_test-74.sock\n", "add                     fcgi:otono-php-"} {
		if !strings.Contains(conf, want) {
			t.Errorf("no %q in\n%s", want, conf)
		}
	}
	// Each site its own backend name: OpenLiteSpeed joins equal ones.
	ls, _ := phprt.Get("8.3", phprt.LSPHP)
	names := map[string]bool{}
	for _, c := range []string{conf, olsVhostConf(olsSite{Domain: "b.test", User: "nobody", Root: "/home/a/b", Safe: "b_test", FPMSocket: "/run/php-fpm/b.sock"}, &rt),
		olsVhostConf(olsSite{Domain: "c.test", User: "nobody", Root: "/home/a/c", Safe: "c_test"}, &ls), olsVhostConf(olsSite{Domain: "d.test", User: "nobody", Root: "/home/a/d", Safe: "d_test"}, &ls)} {
		m := regexp.MustCompile(`extprocessor (otono-php-\S+) \{`).FindStringSubmatch(c)
		if m == nil || names[m[1]] || !strings.Contains(c, ":"+m[1]+" php\n") {
			t.Errorf("backend name %q", m)
			continue
		}
		names[m[1]] = true
	}
	if strings.Contains(conf, "lsphp") || strings.Contains(conf, "phpIniOverride") {
		t.Errorf("lsphp settings:\n%s", conf)
	}
}

// What Go reads and filesRegexp lets through must be a regexp for PCRE too: a pattern of a customer that NGINX
// refuses keeps the site from being written again.
func TestFilesRegexpAlwaysPCRE(t *testing.T) {
	pieces := []string{"a", ".", "*", "+", "?", "^", "$", "(", ")", "(?:", "(?i)", "(?=", "(?!", "(?<!", "{2}", "{1,3}", "[", "]", "[^", "-", "|", `\\.`, `\\`, `\b`, `\w`, `\d`, `\s`, `\$`, ",", ":", "!", "php"}
	random := rand.New(rand.NewPCG(1, 2))
	tried := 0
	for range 60000 {
		arg := ""
		for range 1 + random.IntN(7) {
			arg += pieces[random.IntN(len(pieces))]
		}
		re := filesRegexp("filesmatch", arg)
		if re == "" || tried >= 1500 {
			continue
		}
		tried++
		names := phpNames{uri: "/", files: []string{re}}
		pcre(t, names.regexps()[0], "/a.php") // stops the test on a regexp PCRE does not read
	}
	if tried < 1000 {
		t.Errorf("only %d patterns", tried)
	}
	rules := nginxPHPNameRules("/r/.htaccess\x00<FilesMatch \"\\.x\\\\$\">\n/r/.htaccess\x00SetHandler application/x-httpd-php\n", "/r")
	if !strings.Contains(rules, `\.x\\\\(?=/|$)`) {
		t.Errorf("NGINX reads two backslashes as one: %s", rules)
	}
}

func TestExpandRepeats(t *testing.T) {
	for in, want := range map[string]string{
		"^r\u00e9sum\u00e9-[0-9]{2}$":              "^r\u00e9sum\u00e9-[0-9][0-9]$",
		`a\{2\}b{2}`:                               "", // a brace cannot stand in the name of a context
		"[" + strings.Repeat("a", 400) + "]{0,99}": "",
		"x{1,3}":  "x(?:x(?:x)?)?",
		"(ab){2}": "",
	} {
		if got := expandRepeats(in); got != want {
			t.Errorf("%.40q: %.80q, want %q", in, got, want)
		}
	}
}

// Lines in an <IfVersion> that does not hold are not there for Apache.
func TestUnreadVersion(t *testing.T) {
	r := parseHtaccessAccess("<IfVersion < 2.4>\n<Files a>\nDeny from all\n</Files>\nDeny from all\n</IfVersion>\n<IfVersion >= 2.4>\nRequire ip 192.0.2.1\n</IfVersion>\n")
	if len(r.problems)+len(r.files) > 0 || r.denyAll || len(r.allow) != 1 {
		t.Errorf("%+v", r)
	}
	if r := parseHtaccessAccess("<IfVersion = 2.4>\nRequire all denied\n</IfVersion>\n"); r.hasAuthz || r.denyAll {
		t.Errorf("a block that is not read closes the folder: %+v", r)
	}
	if r := parseHtaccessAccess("<IfVersion >= 2.4>\nRequire all denied\n</IfVersion>\n"); !r.denyAll {
		t.Errorf("a block that is read does not close the folder: %+v", r)
	}
	if r := parseHtaccessAccess("<IfVersion < 2.4>\n</Files>\nRequire all granted\n</IfVersion>\n"); len(r.problems) == 0 || r.hasAuthz {
		t.Errorf("a closing tag of another section ends the block: %+v", r)
	}
	if r := parseHtaccessAccess("<IfVersion < 2.4>\nRequire all denied\n"); len(r.problems) == 0 {
		t.Error("an open <IfVersion> is not reported")
	}
}

// A folder whose name the config cannot hold, with access open to everyone, gets no context: its name
// would be written into the config as it is, and the account chose it.
func TestOLSAccessBlocksUnsafeOpenFolder(t *testing.T) {
	name := "x\n}\nextprocessor evil {"
	folders := []olsFolderAccess{{uri: "/" + name + "/", dir: "/home/a/public_html/" + name, own: true, rules: htaccessRules{open: true}}}
	contexts, rewrites := olsAccessBlocks(olsSite{Domain: "a.test"}, folders, true)
	if strings.Contains(contexts+rewrites, "extprocessor") || strings.Contains(contexts, "context ") {
		t.Fatalf("the folder's name reached the config:\n%s\n%s", contexts, rewrites)
	}
}

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"
)

func TestDetectParseStat(t *testing.T) {
	// The name may hold spaces and brackets: fields are counted after the last ')'.
	raw := "1234 (evil ) name) S 99 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 55555 1000 100"
	ppid, start, ok := parseStat(raw)
	if !ok || ppid != 99 || start != 55555 {
		t.Fatalf("got %d %d %v", ppid, start, ok)
	}
}

func TestDetectHexAddr(t *testing.T) {
	if text, port, loop, ok := hexAddr("0100007F:0050", false); !ok || text != "127.0.0.1:80" || port != 80 || !loop {
		t.Fatalf("v4: %s %d %v %v", text, port, loop, ok)
	}
	if text, _, loop, ok := hexAddr("0000000000000000FFFF00000100007F:1F90", true); !ok || text != "127.0.0.1:8080" || !loop {
		t.Fatalf("mapped: %s %v %v", text, loop, ok)
	}
	if _, _, loop, ok := hexAddr("00000000000000000000000001000000:0016", true); !ok || !loop {
		t.Fatalf("::1 not loopback")
	}
}

func rules(findings []procFinding) string {
	out := []string{}
	for _, f := range findings {
		out = append(out, f.Rule+"/"+f.Severity)
	}
	return strings.Join(out, ",")
}

func TestDetectCheckProcess(t *testing.T) {
	cases := []struct {
		name   string
		p      procEntry
		parent *procEntry
		ports  map[int]bool
		want   string
	}{
		{"miner", procEntry{comm: "xmrig", exe: "/home/a/.x/xmrig"}, nil, nil, "miner-name/critical"},
		{"miner args", procEntry{comm: "systemd-helper", exe: "/home/a/bin/h", cmdline: "h -o stratum+tcp://pool:3333"}, nil, nil, "miner-args/critical"},
		{"tmp", procEntry{comm: "a", exe: "/tmp/a"}, nil, nil, "exe-tmp/critical"},
		{"deleted", procEntry{comm: "node", exe: "/usr/bin/node (deleted)"}, nil, nil, "exe-deleted/warning"},
		// A tool in ~/.acme.sh is normal: nothing.
		{"hidden dir", procEntry{comm: "acme.sh", exe: "/usr/bin/bash", cmdline: "bash /home/a/.acme.sh/acme.sh --cron"}, nil, nil, ""},
		{"kernel name", procEntry{comm: "kworker/0:1", exe: "/home/a/k"}, nil, nil, "kernel-name/critical"},
		{"reverse shell", procEntry{comm: "bash", exe: "/usr/bin/bash", stdioSocket: &sockEntry{state: "01", remote: "1.2.3.4:4444", remotePort: 4444}}, nil, nil, "reverse-shell/critical"},
		{"listen 8888 warning only", procEntry{comm: "python3", exe: "/usr/bin/python3", sockets: []sockEntry{{state: "0A", local: "0.0.0.0:8888", localPort: 8888}}}, nil, nil, "listen/warning"},
		{"nc listen", procEntry{comm: "nc", exe: "/usr/bin/nc", sockets: []sockEntry{{state: "0A", local: "0.0.0.0:31337", localPort: 31337}}}, nil, nil, "bind-shell/critical"},
		{"node listen", procEntry{comm: "node", exe: "/usr/bin/node", sockets: []sockEntry{{state: "0A", local: "0.0.0.0:9999", localPort: 9999}}}, nil, nil, "listen/warning"},
		{"app port", procEntry{comm: "node", exe: "/usr/bin/node", sockets: []sockEntry{{state: "0A", local: "0.0.0.0:3000", localPort: 3000}}}, nil, map[int]bool{3000: true}, ""},
		{"loopback listen", procEntry{comm: "node", exe: "/usr/bin/node", sockets: []sockEntry{{state: "0A", local: "127.0.0.1:3000", localPort: 3000, localLoop: true}}}, nil, nil, ""},
		{"mail from php", procEntry{comm: "sh", exe: "/usr/bin/bash", cmdline: "sh -c /usr/sbin/sendmail -t -i"}, &procEntry{comm: "php-fpm"}, nil, ""},
		{"shell from php", procEntry{comm: "sh", exe: "/usr/bin/bash", cmdline: "sh -c id"}, &procEntry{comm: "php-fpm"}, nil, "php-shell/warning"},
		{"curl from php", procEntry{comm: "wget", exe: "/usr/bin/wget"}, &procEntry{comm: "lsphp"}, nil, "php-child/critical"},
	}
	for _, c := range cases {
		if got := rules(checkProcess(c.p, c.parent, c.ports)); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestDetectMailCounts(t *testing.T) {
	now := time.Date(2026, 12, 11, 19, 30, 0, 0, time.UTC)
	log := strings.Join([]string{
		"2026-12-11T19:01:00.000000+00:00 h postfix/pickup[1]: ABC123: uid=1005 from=<a@x.test>",
		"2026-12-11T19:01:00.100000+00:00 h postfix/qmgr[2]: ABC123: from=<a@x.test>, size=100, nrcpt=3 (queue active)",
		"2026-12-11T19:05:00.000000+00:00 h postfix/qmgr[2]: ABC123: from=<a@x.test>, size=100, nrcpt=3 (queue active)", // retry: once
		"2026-12-11T19:02:00.000000+00:00 h postfix/submission/smtpd[3]: DEF456: client=x[1.2.3.4], sasl_method=LOGIN, sasl_username=Bob@Y.test",
		"2026-12-11T19:02:01.000000+00:00 h postfix/qmgr[2]: DEF456: from=<bob@y.test>, size=100, nrcpt=2 (queue active)",
		"2026-12-11T19:02:02.000000+00:00 h postfix/qmgr[2]: GHI789: from=<bob@y.test>, size=100, nrcpt=9 (queue active)", // re-injected: no sender
	}, "\n")
	counts := parseMailCounts(strings.NewReader(log), now.Add(-2*time.Hour), now)
	got := map[string]int{}
	for _, c := range counts {
		got[c.Kind+":"+c.Sender+"@"+c.Hour] = c.Count
	}
	if got["uid:1005@2026-12-11T19:00:00Z"] != 3 || got["sasl:bob@y.test@2026-12-11T19:00:00Z"] != 2 || len(got) != 2 {
		t.Fatalf("counts %v", got)
	}
}

func TestDetectAccessLog(t *testing.T) {
	since := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	log := strings.Join([]string{
		`1.2.3.4 - - [11/Dec/2026:19:00:01 +0000] "POST /wp-login.php HTTP/1.1" 200 10 "-" "x"`,
		`1.2.3.4 - - [11/Dec/2026:19:00:02 +0000] "POST /xmlrpc.php HTTP/1.1" 200 10 "-" "x"`,
		`5.6.7.8 - - [11/Dec/2026:19:00:03 +0000] "GET /wp-content/uploads/2026/x.php?c=id HTTP/1.1" 200 10 "-" "x"`,
		`5.6.7.8 - - [11/Dec/2026:19:00:04 +0000] "GET /wp-content/uploads/2026/y.php HTTP/1.1" 404 10 "-" "x"`,
		`5.6.7.8 - - [11/Dec/2026:16:00:04 +0000] "POST /wp-login.php HTTP/1.1" 200 10 "-" "x"`, // too old
	}, "\n")
	out := parseAccessLog(strings.NewReader(log), since)
	if len(out) != 1 || out[0].LoginPosts["wordpress"] != 1 || out[0].LoginPosts["wordpress-xmlrpc"] != 1 || out[0].TopIPs["1.2.3.4"] != 2 || len(out[0].UploadsHits) != 1 {
		t.Fatalf("got %+v", out)
	}
}

func TestDetectUploadsAndHtaccess(t *testing.T) {
	for dir, want := range map[string]bool{
		"wp-content/uploads/2026": true, "blog/wp-content/uploads": true, "images": true,
		"wp-content/plugins/x/images": false, "vendor/media": false, "wp-content/uploads/plugins": true, "src": false,
	} {
		if inUploads(dir) != want {
			t.Errorf("inUploads(%q) != %v", dir, want)
		}
	}
	if sev, _ := checkHtaccess(".htaccess", "AddHandler application/x-httpd-php .jpg\n"); sev != "critical" {
		t.Errorf("fake extension: %q", sev)
	}
	if sev, _ := checkHtaccess(".htaccess", "AddHandler application/x-httpd-ea-php81 .php\n"); sev != "" {
		t.Errorf("PHP version selector flagged: %q", sev)
	}
	if sev, _ := checkHtaccess("wp-content/uploads/.htaccess", "SetHandler application/x-httpd-php\n"); sev != "critical" {
		t.Errorf("handler in uploads: %q", sev)
	}
	if sev, _ := checkHtaccess("wp-content/uploads/x/.htaccess", "SetHandler none\nphp_flag engine off\n"); sev != "" {
		t.Errorf("PHP switched off in uploads: %q", sev)
	}
	if sev, _ := checkHtaccess("wp-content/uploads/x/.htaccess", "php_flag engine on\n"); sev != "warning" {
		t.Errorf("PHP switched on in uploads: %q", sev)
	}
	if sev, _ := checkHtaccess("wp-content/uploads/x/.htaccess", strings.Repeat("php_flag engine off\n", 6)+"php_value auto_prepend_file \"/home/a/engine 0/x.php\"\n"); sev != "warning" {
		t.Errorf("prepend behind engine off: %q", sev)
	}
	if phar := "<?php exit; __HALT_COMPILER(); ?>"; harmlessUpload("a.PHAR", int64(len(phar)), []byte(phar)) || harmlessUpload("a.phar.php", int64(len(phar)), []byte(phar)) {
		t.Error("a phar that ends at its first line can still hold code")
	}
	for code, want := range map[string]bool{"": true, "<?php exit(0); ?>\n{\"a\":1}": true, "<?php die;": true, "<?php\fexit;\n<?php x();": false, "<?php\n// a=b;\n// c=d;\nexit(0);\n?>\nx:1": true, "<?php\n// ?><?php x();\nexit;": false, "<?php\n// a\rx();\nexit;": false, "<?php\n// a\nx();\nexit;": false, "<?php exits(); x();": false, " <?php exit; ?>": false, "<?php if ($a) exit; b();": false} {
		if harmlessUpload("a.php", int64(len(code)), []byte(code)) != want {
			t.Errorf("harmless %q: want %v", code, want)
		}
	}
	if sev, _ := checkHtaccess(".htaccess", "php_value auto_prepend_file /home/a/x.php\n"); sev != "warning" {
		t.Errorf("prepend: %q", sev)
	}
}

func TestDetectFindApps(t *testing.T) {
	tables := map[string]bool{"wp_options": true, "wp_users": true, "wp_usermeta": true, "wp_posts": true, "wp_2_options": true,
		"oc_setting": true, "oc_user": true, "oc_user_group": true, "x;y_options": true,
		"wp_3_options": true, "wp_3_posts": true} // a multisite sub-site (wp_2_ has no posts: not one)
	got := map[string]bool{}
	for _, a := range findApps(tables) {
		got[a.App+":"+a.Prefix+":"+a.UserPrefix] = true
	}
	if len(got) != 3 || !got["wordpress:wp_:"] || !got["opencart:oc_:"] || !got["wordpress:wp_3_:wp_"] {
		t.Fatalf("apps %v", got)
	}
	if sqlIdent("a`b") != "`a``b`" {
		t.Fatal("quoting")
	}
	if !wpCapsRE.MatchString(`a:1:{s:13:"administrator";b:1;}`) || wpCapsRE.MatchString(`a:1:{s:1:"x';";b:1;}`) {
		t.Fatal("caps check")
	}
}

func TestDetectCloakCompare(t *testing.T) {
	if sev, _ := cloakCompare("a.test", 200, "", "hello", 200, "", "hello cheap viagra"); sev != "critical" {
		t.Errorf("spam: %q", sev)
	}
	if sev, _ := cloakCompare("a.test", 200, "", "casino reviews", 200, "", "casino reviews"); sev != "" {
		t.Errorf("same page: %q", sev)
	}
	if sev, _ := cloakCompare("a.test", 200, "", "x", 302, "https://spam.example/", "x"); sev != "critical" {
		t.Errorf("redirect: %q", sev)
	}
}

func TestDetectAuditFixes(t *testing.T) {
	// An escaped quote in the request must not hide the line; the path is decoded.
	log := `203.0.113.9 - - [11/Dec/2026:19:10:00 +0000] "GET /wp-content/uploads//x%2ephp?a=\"b HTTP/1.1" 200 12 "-" "UA"` + "\n" +
		`203.0.113.9 - - [11/Dec/2026:19:11:00 +0000] "POST /WP-LOGIN.PHP/ HTTP/1.1" 200 12 "-" "UA"` + "\n"
	since, _ := time.Parse(time.RFC3339, "2026-12-11T19:00:00Z")
	out := parseAccessLog(strings.NewReader(log), since)
	if len(out) != 1 || len(out[0].UploadsHits) != 1 || out[0].UploadsHits[0].Path != "/wp-content/uploads/x.php" || out[0].LoginPosts["wordpress"] != 1 {
		t.Fatalf("access log: %+v", out)
	}
	// nrcpt is the last field; a sender named nrcpt=9 does not count.
	if m := mailNRcptRE.FindStringSubmatch("x: from=<nrcpt=9@x.test>, size=1, nrcpt=2 (queue active)"); m == nil || m[1] != "2" {
		t.Fatalf("nrcpt: %v", m)
	}
	// Database names: never a system or panel schema.
	for db, want := range map[string]bool{"mau_wp": true, "cpuser_shop": true, "otono_v3": false, "mysql": false, "roundcube": false, "Bad-Name": false} {
		if got := detectDBAllowed(db); got != want {
			t.Errorf("detectDBAllowed(%s) = %v", db, got)
		}
	}
	if got := postsuperCount("postsuper: Released from hold: 0 messages\n", 2); got != 0 {
		t.Errorf("postsuperCount = %d", got)
	}
	if got := postsuperCount("postsuper: Placed on hold: 1 message\n", 2); got != 1 {
		t.Errorf("postsuperCount = %d", got)
	}
	if got := grantDB("mau_wp"); got != "`mau\\_wp`.*" {
		t.Errorf("grantDB = %s", got)
	}
}

func TestHashPluginTree(t *testing.T) {
	dir := t.TempDir()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(dir+"/inc", 0o755))
	must(os.WriteFile(dir+"/main.php", []byte("<?php echo 1;"), 0o644))
	must(os.WriteFile(dir+"/inc/a.php", []byte("<?php echo 2;"), 0o644))
	must(os.WriteFile(dir+"/style.css", []byte("body{}"), 0o644))
	must(os.Symlink("/etc/passwd", dir+"/link.php")) // never followed
	files, incomplete, err := hashPluginTree(dir, 10)
	if err != nil || incomplete {
		t.Fatalf("err %v incomplete %v", err, incomplete)
	}
	sum := sha256.Sum256([]byte("<?php echo 1;"))
	if len(files) != 2 || files["main.php"] != hex.EncodeToString(sum[:]) || files["inc/a.php"] == "" {
		t.Fatalf("files = %v", files)
	}
	if _, incomplete, _ = hashPluginTree(dir, 1); !incomplete {
		t.Error("a cap that was hit must set incomplete")
	}
}

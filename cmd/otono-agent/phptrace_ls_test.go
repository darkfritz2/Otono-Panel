package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"otonopanel/v3/internal/phprt"
)

// TestPhptraceLSRender: a running LiteSpeed trace adds the stub to both vhost renderers, an
// ended or absent one adds nothing, and a site's own auto_prepend_file is left alone. It
// writes a state and stub for a pool no account has, and removes them.
func TestPhptraceLSRender(t *testing.T) {
	const poolKey = "zzt-zz-trace_test"
	defer os.Remove(phptraceStatePath(poolKey))
	defer os.RemoveAll(filepath.Dir(phptraceStub(poolKey)))
	if !fileExists(phptracePrepend) {
		if err := phptraceInstallCode(); err != nil {
			t.Skip("prepend.php cannot be written here:", err)
		}
	}
	rt, _ := phprt.Get("8.3", phprt.LSPHP)
	site := olsSite{Domain: "zz-trace.test", User: "zzt", Root: "/home/zzt/public_html", Safe: "zz-trace_test"}
	opts := phpSiteOpts{Basedir: "/home/zzt/public_html:/home/zzt/tmp"}
	stubLine := "php_value auto_prepend_file \"" + phptraceStub(poolKey) + "\"\n"

	if out := olsVhostConf(site, &rt); strings.Contains(out, "auto_prepend_file") || strings.Contains(out, phptraceCodeDir) {
		t.Fatalf("no trace, but trace lines:\n%s", out)
	}
	st := phptraceState{Mode: "log", Until: time.Now().Unix() + 600, ThresholdMs: 1000, Engine: "openlitespeed"}
	if err := phptraceSave(poolKey, st); err != nil {
		t.Fatal(err)
	}
	if err := phptraceWriteStub(poolKey, "/home/zzt", st); err != nil {
		t.Fatal(err)
	}
	stub, _ := os.ReadFile(phptraceStub(poolKey))
	if !strings.Contains(string(stub), ":L:/home/zzt/tmp/.otono-trace/"+poolKey+"';") || !strings.Contains(string(stub), "require '"+phptracePrepend+"';") {
		t.Fatalf("stub:\n%s", stub)
	}
	out := olsVhostConf(site, &rt)
	lsDir := ":" + phptracePrepend + ":" + phptraceCodeDir + "/sites/" + poolKey + "/"
	if !strings.Contains(out, stubLine) || !strings.Contains(out, "php_admin_value open_basedir \"/home/zzt/public_html:/nonexistent"+lsDir+"\"\n") {
		t.Fatalf("OLS trace lines missing:\n%s", out)
	}
	ls := lswsVhostPHP("zzt", &rt, phptraceLSOpts(poolKey, opts), "/home/zzt/tmp")
	if !strings.Contains(ls, stubLine) || !strings.Contains(ls, lsDir+"\"") {
		t.Fatalf("LSWS trace lines missing:\n%s", ls)
	}
	own := opts
	own.Lines = []string{"php_value auto_prepend_file /home/zzt/waf.php"}
	if got := phptraceLSOpts(poolKey, own); strings.Contains(strings.Join(got.Lines, "\n"), phptraceStub(poolKey)) || got.Basedir != own.Basedir {
		t.Fatalf("a site's own prepend was replaced: %+v", got)
	}
	// An FPM pool of the same name gets no FPM block from an LS trace.
	if phptraceLines(poolKey, "/home/zzt") != "" {
		t.Fatal("FPM lines for an LS trace")
	}

	// Stopped: the stub stays, inert, and the vhosts lose the lines.
	_ = os.Remove(phptraceStatePath(poolKey))
	if err := phptraceWriteStub(poolKey, "/home/zzt", phptraceState{}); err != nil {
		t.Fatal(err)
	}
	if stub, _ := os.ReadFile(phptraceStub(poolKey)); string(stub) != "<?php\n" {
		t.Fatalf("inert stub: %q", stub)
	}
	if out := olsVhostConf(site, &rt); strings.Contains(out, "auto_prepend_file") {
		t.Fatalf("stopped trace still rendered:\n%s", out)
	}
	if err := phptraceWriteStub("../x", "/home/zzt", st); err == nil {
		t.Fatal("bad pool key accepted")
	}
	if err := phptraceWriteStub(poolKey, "/home/zz't", st); err == nil {
		t.Fatal("quote in the spool path accepted")
	}
}

func TestParseSlowlog(t *testing.T) {
	at := time.Now().Add(-time.Minute).Format("02-Jan-2006 15:04:05")
	log := "\n[" + at + "]  [pool otono-u-a_test] pid 941997\n" +
		"script_filename = /home/u/public_html/slow.php\n" +
		"[0x00007f1ef8e17110] usleep() /home/u/public_html/slow.php:2\n" +
		"[0x00007f1ef8e170c0] wpdb->query() /home/u/public_html/wp-includes/class-wpdb.php:3\n" +
		"[0x00007f1ef8e17090] class@anonymous->run() /home/u/public_html/a;b.php:9\n" +
		"[0x00007f1ef8e17070] outer() /home/u/public_html/slow.php:4\n\n" +
		"[01-Jan-2001 00:00:00]  [pool x] pid 1\nscript_filename = /old\n[0x1] f() /a:1\n"
	entries := parseSlowlog(strings.NewReader(log), "/home/u")
	if len(entries) != 1 || entries[0].script != "public_html/slow.php" || len(entries[0].frames) != 4 || entries[0].frames[1] != "wpdb::query@public_html/wp-includes/class-wpdb.php" ||
		entries[0].frames[2] != "class_anonymous::run@public_html/a_b.php" {
		t.Fatalf("%+v", entries)
	}
	m, ok := slowSample(entries[0], 1500) // the slow log counts whole seconds
	if !ok || m["source"] != "slowlog" || m["ms"] != 2000 {
		t.Fatalf("%+v", m)
	}
	waits := m["waits"].([]map[string]any)
	if len(waits) != 1 || waits[0]["name"] != "sleep" {
		t.Fatalf("waits %+v", waits)
	}
	if stacks := m["stacks"].([]map[string]any); !strings.HasPrefix(stacks[0]["stack"].(string), "outer@") {
		t.Fatalf("stack order %+v", stacks)
	}
}

func TestPhptraceLightLine(t *testing.T) {
	now := time.Now().Unix()
	l, ok := phptraceSample{At: now, URI: "/a?token=x", Method: "GET", Status: 200, Ms: 400, CPUMs: 100, MemKb: 2048, Light: 1, Script: "/home/u/public_html/a.php"}.lightLine("/home/u")
	if !ok || l.uri != "/a" || l.cpuPct != 25 || l.script != "/home/u/public_html/a.php" {
		t.Fatalf("%+v %v", l, ok)
	}
	in := "/home/u/public_html/a.php"
	for _, bad := range []phptraceSample{{At: now - 9*86400, Script: in}, {At: now, Ms: -1, Script: in}, {At: now, Status: 5000, Script: in}, {At: now},
		{At: now, Script: "/home/u2/x.php"}, {At: now, Script: "made-up-name"}} {
		if _, ok := bad.lightLine("/home/u"); ok {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

// TestPhptraceSpoolProfile: a profile line as prepend.php writes it (here from lsphp 8.3,
// a request that only slept, so no CPU samples) is read and analysed.
func TestPhptraceSpoolProfile(t *testing.T) {
	line := `{"t":` + strconv.FormatInt(time.Now().Unix(), 10) + `,"u":"/slow.php","m":"GET","s":200,"d":2501,"c":4,"k":2048,"x":{"{main}@slow.php;outer@slow.php;waitdb@slow.php":250},"y":{}}`
	var s phptraceSample
	if err := json.Unmarshal([]byte(line), &s); err != nil {
		t.Fatal(err)
	}
	if m, ok := phptraceAnalyse(s); !ok || m["ms"] != 2501 {
		t.Fatalf("%+v %v", m, ok)
	}
}

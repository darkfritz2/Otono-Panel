package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestArchive(t *testing.T) {
	old := mailScanArchiveDir
	mailScanArchiveDir = t.TempDir()
	defer func() { mailScanArchiveDir = old }()
	cfg := scanDefaults(scanConfig{Archive: true})
	a := scanMeta{Recipient: "u@a.test", Domain: "a.test", Subject: "one"}
	b := scanMeta{Recipient: "u@b.test", Domain: "b.test", Subject: "two"}
	archiveStore(cfg, &a, "Subject: one\n\nbody\n", "deliver")
	archiveStore(cfg, &b, "Subject: two\n\nbody\n", "delete")
	if a.Archive == "" || b.Archive == "" {
		t.Fatal("not archived")
	}
	m, body, err := archiveLoad(a.Archive)
	if err != nil || m.Domain != "a.test" || body != "Subject: one\n\nbody\n" {
		t.Fatalf("load: %v %+v", err, m)
	}
	for _, bad := range []string{"", "../x", "20261209-zz", a.Archive[:9] + "000000000000000000000000"} {
		if _, _, err := archiveLoad(bad); err == nil {
			t.Errorf("loaded %q", bad)
		}
	}
	archiveClean(30, "a.test")
	if _, _, err := archiveLoad(a.Archive); err == nil {
		t.Error("forgotten domain still archived")
	}
	if _, _, err := archiveLoad(b.Archive); err != nil {
		t.Error("other domain removed")
	}
	// A day folder past the retention goes.
	oldDay := filepath.Join(mailScanArchiveDir, "20000101")
	_ = os.MkdirAll(oldDay, 0700)
	archiveClean(30, "")
	if _, err := os.Stat(oldDay); err == nil {
		t.Error("old day kept")
	}
	// Off, or full: nothing is written.
	c := scanMeta{Domain: "a.test"}
	archiveStore(scanDefaults(scanConfig{}), &c, "x", "deliver")
	if c.Archive != "" {
		t.Error("archived while off")
	}
	archiveStore(scanDefaults(scanConfig{Archive: true, ArchiveMB: 1}), &c, string(make([]byte, 2<<20)), "deliver")
	if c.Archive != "" {
		t.Error("archived past the limit")
	}
}

func TestValidSARules(t *testing.T) {
	for _, ok := range []string{"", "score GTUBE 1000\n", "header LOCAL_X Subject =~ /x/\nscore LOCAL_X 1\n", "# loadplugin in a comment\n"} {
		if err := validSARules(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"loadplugin Mail::SpamAssassin::Plugin::X /tmp/x.pm\n", "  TryPlugin X\n", "include /etc/shadow\n", "lang . loadplugin X /tmp/x.pm\n", "Pyzor-Path /tmp/x\n", "user_scores_dsn DBI:x\n", "bayes_sql_dsn x\n", "a\x00b", string(make([]byte, 200<<10))} {
		if err := validSARules(bad); err == nil {
			t.Errorf("accepted %.30q", bad)
		}
	}
}

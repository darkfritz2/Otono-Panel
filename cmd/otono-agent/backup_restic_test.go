package main

import (
	"archive/tar"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The home's entries map under homedir/; the home itself, other paths and . or .. parts
// are refused (a restore writes these names as the user).
func TestResticHomeName(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"home/zz/a/b.txt", "homedir/a/b.txt", true},
		{"/home/zz/a/", "homedir/a/", true},
		{"home/zz/", "", false},
		{"home/zz", "", false},
		{"home/zzother/x", "", false},
		{"etc/passwd", "", false},
		{"home/zz/a/../../etc/passwd", "", false},
		{"home/zz/./x", "", false},
		{"home/zz//x", "", false},
	}
	for _, c := range cases {
		got, ok := resticHomeName(c.in, "/home/zz", "")
		if ok != c.ok || got != c.want {
			t.Errorf("resticHomeName(%q) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
	if got, _ := resticHomeName("home/zz/x", "/home/zz", "cpmove-zz/"); got != "cpmove-zz/homedir/x" {
		t.Errorf("prefix: %q", got)
	}
}

// A marker with a bad id or home is not taken for a restic snapshot.
func TestReadResticRef(t *testing.T) {
	// The marker's folder is snapshots/<user>/<stamp>: the stage must be <user>'s.
	dir := filepath.Join(t.TempDir(), "zzt", "20261211T000000Z")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("a", 64)
	stage := `,"stage":"/var/backups/otono/restic-stage/zzt"`
	write := func(body string) {
		if err := os.WriteFile(filepath.Join(dir, resticMarker), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"engine":"restic","snapshot":"` + id + `","home":"/home/zz","uid":5003` + stage + `,"mail":["zz.test"]}`)
	if ref, ok := readResticRef(dir); !ok || ref.UID != 5003 || ref.Home != "/home/zz" || len(ref.Mail) != 1 {
		t.Fatalf("valid marker refused: %v %v", ref, ok)
	}
	for _, bad := range []string{
		`{"engine":"restic","snapshot":"abc","home":"/home/zz","uid":1}`,
		`{"engine":"restic","snapshot":"` + id + `","home":"/etc","uid":1}`,
		`{"engine":"restic","snapshot":"` + id + `","home":"/home/zz/../../etc","uid":1}`,
		`{"engine":"rsync","snapshot":"` + id + `","home":"/home/zz","uid":1}`,
		`{"engine":"restic","snapshot":"` + id + `","home":"/home/zz","uid":5003}`, // no stage
		`{"engine":"restic","snapshot":"` + id + `","home":"/home/zz","uid":5003,"stage":"/var/backups/otono/restic-stage/other"}`,
		`{"engine":"restic","snapshot":"` + id + `","home":"/home/zz","uid":5003` + stage + `,"mail":["../etc"]}`,
		`{"engine":"restic","snapshot":"` + id + `","home":"/home/zz","uid":999` + stage + `}`,
		`not json`,
	} {
		write(bad)
		if _, ok := readResticRef(dir); ok {
			t.Errorf("bad marker accepted: %s", bad)
		}
	}
}

// Only what the account could read itself leaves a restic home.
func TestResticKeep(t *testing.T) {
	cases := []struct {
		uid  int
		mode int64
		keep bool
	}{
		{5003, 0o600, true}, // its own, even unreadable by others
		{5003, 0o000, true}, // its own: it could chmod it
		{0, 0o600, false},   // root-only
		{0, 0o644, true},    // root's but world-readable
		{48, 0o640, false},  // apache's, group-only
		{1001, 0o604, true}, // another uid, world-readable
	}
	for _, c := range cases {
		if got := resticKeep(&tar.Header{Uid: c.uid, Mode: c.mode}, 5003); got != c.keep {
			t.Errorf("uid %d mode %o: keep %v, want %v", c.uid, c.mode, got, c.keep)
		}
	}
}

// Names in a dump map below their base only.
func TestResticRel(t *testing.T) {
	base := "/var/backups/otono/restic-stage/zz"
	for in, want := range map[string]string{
		"var/backups/otono/restic-stage/zz/mysql/a.sql": "mysql/a.sql",
		"var/backups/otono/restic-stage/zz/mysql.sql":   "mysql.sql",
		"var/backups/otono/restic-stage/zz/":            "",
		"var/backups/otono/restic-stage/zzz/x":          "",
		"var/backups/otono/restic-stage/zz/../x":        "",
	} {
		if got, _ := resticRel(in, base); got != want {
			t.Errorf("resticRel(%q) = %q, want %q", in, got, want)
		}
	}
}

package main

import (
	"compress/gzip"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const upgradeRPMs = `bash 5.2-1.x86_64 bash-5.2-1.src.rpm
mariadb-connector-c 3.4.4-1.x86_64 mariadb-connector-c-3.4.4-1.src.rpm
mariadb-server 10.11.19-1.x86_64 mariadb10.11-10.11.19-1.src.rpm
mariadb 10.11.19-1.x86_64 mariadb10.11-10.11.19-1.src.rpm
mariadb-common 10.11.19-1.noarch mariadb10.11-10.11.19-1.src.rpm`

// fakeServer answers the commands of an upgrade. Only files below the test's folder change; no
// command reaches the real server but cp and sync on those files.
type fakeServer struct {
	m        *mariadbUpgrade
	log      []string
	fail     map[string]string // the command line starts with the key: its output, and an error
	answer   map[string]string // the same, without an error
	version  string
	active   bool
	healthy  bool
	loginErr error
}

func newFakeServer(t *testing.T) *fakeServer {
	root := t.TempDir()
	f := &fakeServer{version: "10.11.19", active: true, healthy: true, fail: map[string]string{}, answer: map[string]string{}}
	f.m = &mariadbUpgrade{data: filepath.Join(root, "mysql"), conf: filepath.Join(root, "my.cnf"), confDir: filepath.Join(root, "my.cnf.d"),
		work: filepath.Join(root, "upgrade"), status: filepath.Join(root, "agent", "status.json"), panelDB: "otono_v3", panel: true, run: f.run,
		sleep: func(time.Duration) {}, free: func(string) uint64 { return 1 << 40 }, healthy: func() bool { return f.healthy },
		panelLogin: func(string) error { return f.loginErr },
		dump:       func(file string) error { return os.WriteFile(file, []byte("dump"), 0600) }}
	for file, text := range map[string]string{"mysql/ibdata1": "old", "my.cnf": "[client]\n", "my.cnf.d/server.cnf": "[mysqld]\nx=1\n[mariadb-10.11]\n# none\n"} {
		path := filepath.Join(root, file)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0755), os.WriteFile(path, []byte(text), 0644)); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func (f *fakeServer) run(_ time.Duration, name string, args ...string) (string, error) {
	line := name + " " + strings.Join(args, " ")
	f.log = append(f.log, line)
	for start, out := range f.fail {
		if strings.HasPrefix(line, start) {
			return out, errors.New("exit status 1")
		}
	}
	for start, out := range f.answer {
		if strings.HasPrefix(line, start) {
			return out, nil
		}
	}
	no := errors.New("exit status 1")
	has := func(part string) bool { return strings.Contains(line, part) }
	switch {
	case name == "cp" || name == "sync":
		out, err := exec.Command(name, args...).CombinedOutput()
		return string(out), err
	case name == "pgrep" || name == "mountpoint" || name == "test":
		return "", no
	case has("is-active"):
		if f.active {
			return "", nil
		}
		return "", no
	case line == "systemctl stop mariadb":
		f.active = false
	case line == "systemctl start mariadb":
		f.active = true
		if f.version != "10.11.19" {
			_ = os.WriteFile(filepath.Join(f.m.data, "ibdata1"), []byte("new"), 0644)
		}
	case name == "rpm" && args[0] == "-qf":
		return "mariadb-server " + f.version, nil
	case name == "rpm":
		return upgradeRPMs, nil
	case name == "uname":
		return "x86_64", nil
	case name == "rpmkeys":
		return args[1] + ": digests signatures OK", nil
	case name == "dnf" && has("--resolve"): // as dnf 4 answers when both versions are packages of the system
		return "package mariadb11.8-common conflicts with mariadb-common-any provided by mariadb-common", no
	case name == "dnf" && has("download"):
		i := slices.IndexFunc(args, func(a string) bool { return strings.HasPrefix(a, "--destdir=") })
		for _, pkg := range args[i+1:] {
			_ = os.WriteFile(filepath.Join(strings.TrimPrefix(args[i], "--destdir="), pkg+".rpm"), nil, 0600)
		}
	case name == "dnf" && has("tsflags=test"):
		return "Installing:\n mariadb11.8 x86_64 3:11.8.9-1 @commandline 1 M\nRemoving dependent packages:\n mariadb x86_64 3:10.11.19-1 @appstream 1 M\n\nTransaction Summary", nil
	case name == "dnf" && has("/new/"):
		f.version = "11.8.9"
	case name == "dnf" && has("/old/"):
		f.version = "10.11.19"
	case name == "mariadb" && has("VERSION()"):
		return f.version + "-MariaDB", nil
	case name == "mariadb" && has("wsrep_on"):
		return "datadir\t" + f.m.data + "/\ninnodb_data_home_dir\t\ninnodb_log_group_home_dir\t./\nwsrep_on\tOFF", nil
	case name == "mariadb" && has("GROUP BY TABLE_SCHEMA"):
		return "otono_v3\t60\nzz_shop\t12", nil
	case name == "mariadb" && (has("COUNT(*)") || has("SUM(")):
		return "0", nil
	}
	return "", nil
}

func (f *fakeServer) prepared(t *testing.T) mariadbUpgradeStatus {
	st, err := f.m.prepare("11.8", func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.m.writeStatus(st); err != nil {
		t.Fatal(err)
	}
	f.log = nil
	return st
}

func (f *fakeServer) content(t *testing.T) string {
	raw, err := os.ReadFile(filepath.Join(f.m.data, "ibdata1"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func (f *fakeServer) did(start string) int {
	return slices.IndexFunc(f.log, func(l string) bool { return strings.HasPrefix(l, start) })
}

func TestMariadbUpgradeChecks(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*fakeServer)
		want   string
	}{
		"not newer":     {func(f *fakeServer) { f.version = "11.8.2" }, "not newer"},
		"not a package": {func(f *fakeServer) { f.fail["rpm -qf"] = "not owned" }, "not installed from the packages"},
		"own disk":      {func(f *fakeServer) { f.answer["mountpoint"] = "" }, "disk of its own"},
		"elsewhere":     {func(f *fakeServer) { f.answer["mariadb -N -B -e SHOW GLOBAL"] = "innodb_undo_directory\t/ssd/undo" }, "keeps files outside"},
		"galera":        {func(f *fakeServer) { f.answer["mariadb -N -B -e SHOW GLOBAL"] = "wsrep_on\tON" }, "Galera"},
		"replica":       {func(f *fakeServer) { f.answer["mariadb -N -B -e SHOW ALL SLAVES"] = "x" }, "replication"},
		"source": {func(f *fakeServer) {
			f.answer["mariadb -N -B -e SELECT COUNT(*) FROM information_schema.PROCESSLIST"] = "1"
		}, "replication"},
		"import running": {func(f *fakeServer) { f.answer["pgrep -x mariadb-import"] = "12" }, "import of a database is running"},
		"no panel tables": {func(f *fakeServer) {
			f.answer["mariadb -N -B -e SELECT TABLE_SCHEMA"] = "zz_shop\t3"
		}, "panel's own database"},
		"linked table": {func(f *fakeServer) { _ = os.Symlink("/ssd/t.ibd", filepath.Join(f.m.data, "t.ibd")) }, "outside the data folder"},
		"version group": {func(f *fakeServer) {
			_ = os.WriteFile(filepath.Join(f.m.confDir, "a.cnf"), []byte("[mariadb-10.11]\nx=1\n"), 0644)
		}, "only MariaDB 10.11 reads"},
		"disk":         {func(f *fakeServer) { f.m.free = func(string) uint64 { return 1 << 30 } }, "not enough disk space"},
		"broken table": {func(f *fakeServer) { f.answer["mariadb-check"] = "zz_shop.a\nerror    : Corrupt\nzz_shop.b  OK" }, "zz_shop.a: Corrupt"},
		"no way back": {func(f *fakeServer) {
			f.fail["dnf -q -y download --arch=noarch,x86_64 --destdir="+f.m.work] = "No package"
		}, "needed for the way back"},
		"unsigned": {func(f *fakeServer) { f.answer["rpmkeys"] = "x.rpm: digests OK" }, "signature"},
		"others removed": {func(f *fakeServer) {
			f.answer["dnf -y --disablerepo=* --allowerasing --setopt"] = "Removing:\n mariadb x 1 r 1 M\n php-mysqlnd x 1 r 1 M\n"
		}, "remove other packages: php-mysqlnd"},
		"refused setting": {func(f *fakeServer) {
			f.fail[f.m.work] = "2026 0 [Warning] a\n2026 0 [ERROR] /x/mariadbd: unknown variable 'x=1'\n"
		}, "unknown variable 'x=1'"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeServer(t)
			c.change(f)
			_, err := f.m.prepare("11.8", func(string) {})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			if left, _ := filepath.Glob(filepath.Join(f.m.work, "*")); len(left) != 0 {
				t.Errorf("left %v", left)
			}
			if f.did("systemctl") != -1 || f.did("dnf -y --disablerepo=* --allowerasing install") != -1 {
				t.Errorf("a check changed the server: %v", f.log)
			}
		})
	}
}

func TestMariadbUpgradeApplies(t *testing.T) {
	f := newFakeServer(t)
	st := f.prepared(t)
	if want := filepath.Join(st.Folder, "new", "mariadb11.8-server.rpm"); !fileExists(want) {
		t.Errorf("%s was not fetched", want)
	}
	// rpm sets a changed file aside and the new package brings its own.
	conf := filepath.Join(f.m.confDir, "server.cnf")
	inner := f.m.run
	f.m.run = func(d time.Duration, name string, args ...string) (string, error) {
		out, err := inner(d, name, args...)
		if name == "dnf" && err == nil {
			_ = errors.Join(os.Rename(conf, conf+".rpmsave"), os.WriteFile(conf, []byte("new default"), 0644))
		}
		return out, err
	}
	f.m.apply()
	got, _ := f.m.readStatus()
	if got.State != "ok" || f.version != "11.8.9" || !f.active || f.content(t) != "new" {
		t.Fatalf("%+v, version %s", got, f.version)
	}
	if raw, _ := os.ReadFile(conf); !strings.Contains(string(raw), "x=1") {
		t.Errorf("the administrator's settings are gone: %s", raw)
	}
	if raw, _ := os.ReadFile(filepath.Join(st.Folder, "data", "ibdata1")); string(raw) != "old" || !fileExists(filepath.Join(st.Folder, "all.sql.gz")) {
		t.Error("the copy of the old data or the dump is missing")
	}
	if file, _ := f.m.isolated(); fileExists(file) {
		t.Error("the server is still closed to the sites")
	}
	last := -1
	for _, want := range []string{"systemctl stop otonod", "mariadb -N -B -e SET GLOBAL innodb_fast_shutdown=0", "systemctl stop mariadb", "cp -a --reflink=auto",
		"dnf -y", "systemctl enable mariadb", "systemctl start mariadb", "mariadb-upgrade --socket", "mariadb --socket", "systemctl start otonod"} {
		i := f.did(want)
		if i <= last {
			t.Errorf("%q at %d, after %d:\n%s", want, i, last, strings.Join(f.log, "\n"))
		}
		last = i
	}
	// A second upgrade waits until the copies are removed.
	if _, err := f.m.prepare("12.3", func(string) {}); err == nil || !strings.Contains(err.Error(), "still there") {
		t.Errorf("prepared over the last copies: %v", err)
	}
	if _, err := f.m.clean(); err != nil || fileExists(st.Folder) {
		t.Errorf("clean: %v", err)
	}
}

// Every failing step leaves the old server running with the old data, and the panel started.
func TestMariadbUpgradeGoesBack(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*fakeServer)
		state  string
	}{
		"job running": {func(f *fakeServer) { f.answer["mariadb -N -B -e SELECT COUNT(*) FROM `otono_v3`.jobs"] = "1" }, "not_applied"},
		"dump":        {func(f *fakeServer) { f.m.dump = func(string) error { return errors.New("disk full") } }, "not_applied"},
		"data copy":   {func(f *fakeServer) { f.fail["cp -a --reflink=auto"] = "No space left" }, "not_applied"},
		"packages": {func(f *fakeServer) {
			f.fail["dnf -y --disablerepo=* --allowerasing install "+f.m.work] = "conflict"
		}, "rolled_back"},
		"start": {func(f *fakeServer) {
			f.m.run = func(d time.Duration, name string, args ...string) (string, error) {
				if f.version != "10.11.19" && name+" "+strings.Join(args, " ") == "systemctl start mariadb" {
					return "", errors.New("exit status 1")
				}
				return f.run(d, name, args...)
			}
		}, "rolled_back"},
		"system tables": {func(f *fakeServer) { f.fail["mariadb-upgrade"] = "FATAL" }, "rolled_back"},
		"lost tables": {func(f *fakeServer) {
			f.answer["mariadb --socket="+filepath.Join(f.m.data, "otono-upgrade.sock")+" -N -B -e SELECT TABLE_SCHEMA"] = "otono_v3\t60"
		}, "rolled_back"},
		"panel sign-in": {func(f *fakeServer) { f.loginErr = errors.New("denied") }, "rolled_back"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeServer(t)
			st := f.prepared(t)
			c.change(f)
			f.m.apply()
			got, _ := f.m.readStatus()
			if got.State != c.state || got.Message == "" || len(got.Manual) != 0 {
				t.Fatalf("%+v", got)
			}
			if f.version != "10.11.19" || !f.active || f.content(t) != "old" {
				t.Errorf("version %s, running %v, data %s\n%s", f.version, f.active, f.content(t), strings.Join(f.log, "\n"))
			}
			if file, _ := f.m.isolated(); fileExists(file) {
				t.Error("the server is closed to the sites")
			}
			if f.did("systemctl start otonod") == -1 {
				t.Error("the panel was not started")
			}
			if c.state == "rolled_back" && !fileExists(filepath.Join(st.Folder, "data-failed")) {
				t.Error("data-failed was removed")
			}
			if fileExists(st.Folder) != (c.state == "rolled_back") {
				t.Errorf("folder kept: %v", fileExists(st.Folder))
			}
		})
	}
}

// A server beside the panel's: no panel to stop, and no panel database to look for.
func TestMariadbUpgradeOnAnotherServer(t *testing.T) {
	for _, broken := range []bool{false, true} {
		f := newFakeServer(t)
		f.m.panel, f.m.panelDB, f.healthy = false, "", false
		f.m.panelLogin = func(string) error { return errors.New("no panel here") }
		st := f.prepared(t)
		want := "ok"
		if broken {
			want, f.fail["mariadb-upgrade"] = "rolled_back", "FATAL"
		}
		f.m.apply()
		if got, _ := f.m.readStatus(); got.State != want {
			t.Errorf("%+v", got)
		}
		if f.did("systemctl stop otonod") != -1 || f.did("systemctl start otonod") != -1 || strings.Contains(strings.Join(f.m.manual(st), "\n"), "otonod") {
			t.Error("it speaks of a panel this server does not have")
		}
	}
}

func TestMariadbUpgradeNamesTheWayBack(t *testing.T) {
	f := newFakeServer(t)
	st := f.prepared(t)
	f.fail["mariadb-upgrade"] = "FATAL"
	f.fail["dnf -y --disablerepo=* --allowerasing install "+filepath.Join(st.Folder, "old")] = "broken"
	f.m.apply()
	got, _ := f.m.readStatus()
	manual := strings.Join(got.Manual, "\n")
	if got.State != "failed" || !strings.Contains(manual, "/old/*.rpm") || !strings.Contains(manual, "mv "+st.Folder+"/data "+f.m.data) {
		t.Fatalf("%+v", got)
	}
	if f.did("systemctl start otonod") == -1 {
		t.Error("the panel was not started")
	}
	if _, err := f.m.clean(); err == nil || !fileExists(filepath.Join(st.Folder, "data", "ibdata1")) {
		t.Error("the only good copy was removed")
	}
}

func TestMariadbOffers(t *testing.T) {
	out := "mariadb-server 10.11.20\nmariadb11.8-server 11.8.8\nmariadb11.8-server 11.8.9\nmariadb10.6-server 10.6.2\nmariadb-server-galera 11.8.9\nmariadb12.3-server 12.3.1\n"
	if got := fmt.Sprint(mariadbOffers(out, "10.11")); got != "[map[series:11.8 supportEnds:2028-06-04 version:11.8.9] map[series:12.3 supportEnds:2029-06-12 version:12.3.1]]" {
		t.Error(got)
	}
	if mariadbCompare("10.11", "10.6") <= 0 || mariadbCompare("11.4", "11.4") != 0 {
		t.Error("order of versions")
	}
}

func TestMariadbDumpComplete(t *testing.T) {
	for text, good := range map[string]bool{"a\n-- Dump completed on 2026\n": true, "a\n": false} {
		file := filepath.Join(t.TempDir(), "d.gz")
		out, _ := os.Create(file)
		zip := gzip.NewWriter(out)
		_, _ = zip.Write([]byte(text))
		_ = errors.Join(zip.Close(), out.Close())
		if err := dumpComplete(file); (err == nil) != good {
			t.Errorf("%q: %v", text, err)
		}
	}
}

// Once the sites can write, nothing goes back by itself: their new data is only in the new version.
func TestMariadbUpgradeStaysOnceOpen(t *testing.T) {
	for name, broken := range map[string]string{"start": "systemctl start mariadb", "version": "mariadb -N -B -e SELECT VERSION()"} {
		t.Run(name, func(t *testing.T) {
			f := newFakeServer(t)
			st := f.prepared(t)
			file, _ := f.m.isolated()
			f.m.run = func(d time.Duration, name string, args ...string) (string, error) {
				// The system tables are done and the file that keeps the sites out is gone: the opening.
				if name+" "+strings.Join(args, " ") == broken && f.did("mariadb-upgrade") != -1 && !fileExists(file) {
					return "broken", errors.New("exit status 1")
				}
				return f.run(d, name, args...)
			}
			f.m.apply()
			got, _ := f.m.readStatus()
			manual := strings.Join(got.Manual, "\n")
			if got.State != "failed" || got.Opened == "" || !strings.Contains(manual, got.Opened) || !strings.Contains(manual, "systemctl restart mariadb") {
				t.Fatalf("%+v", got)
			}
			if f.version != "11.8.9" || f.content(t) != "new" || f.did("dnf -y --disablerepo=* --allowerasing install "+filepath.Join(st.Folder, "old")) != -1 {
				t.Errorf("went back: version %s, data %s", f.version, f.content(t))
			}
			if f.did("systemctl start otonod") == -1 {
				t.Error("the panel was not started")
			}
			if _, err := f.m.clean(); err == nil {
				t.Error("the copies were removed")
			}
		})
	}
}

package main

// The part of a MariaDB upgrade that changes the server. It runs in a unit of its own, because the
// panel is stopped meanwhile. Nothing is downloaded here: prepare (mariadb_upgrade.go) fetched the
// packages of both versions.

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
)

// mariadbUpgradeApply runs as "otono-agent mariadb-upgrade-apply".
func mariadbUpgradeApply() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	time.Sleep(10 * time.Second) // let the worker record the job before otonod stops
	localMariadbUpgrade().apply()
}

// isolated is the settings file that keeps the sites out while the new version is checked, and the
// socket it answers on then. A failed check can still go back without losing a visitor's order.
func (m *mariadbUpgrade) isolated() (file, socket string) {
	return filepath.Join(m.confDir, "zz-otono-upgrade.cnf"), filepath.Join(m.data, "otono-upgrade.sock")
}

// mariadbOpening is the step from which on the sites may write to the new version. Nothing goes
// back by itself then: the old data does not have what they saved since.
const mariadbOpening = "opening MariaDB to the sites"

var errMariadbOpen = errors.New("MariaDB was open to the sites already")

// manual is the way back by hand, in the order of rollback.
func (m *mariadbUpgrade) manual(st mariadbUpgradeStatus) []string {
	file, _ := m.isolated()
	stop, start := "systemctl stop otonod mariadb", []string{"systemctl start otonod"}
	if !m.panel {
		stop, start = "systemctl stop mariadb", nil
	}
	steps := []string{stop, "rm -f " + file}
	if st.Step == mariadbOpening {
		steps = append([]string{
			"# First try to keep the new version: journalctl -u mariadb says what is wrong. When that is repaired:",
			"rm -f " + file, "systemctl restart mariadb",
		}, start...)
		steps = append(steps,
			"# Only when it cannot be repaired, go back. Everything the sites saved since "+st.Opened+" is then only in "+st.Folder+"/data-failed: keep that folder.",
			stop)
	}
	if fileExists(filepath.Join(st.Folder, "data")) { // otherwise the data folder is still the old one
		steps = append(steps,
			"dnf -y --disablerepo='*' --allowerasing install "+st.Folder+"/old/*.rpm",
			"mv "+m.data+" "+st.Folder+"/data-failed",
			"mv "+st.Folder+"/data "+m.data,
			"cp -a "+st.Folder+"/my.cnf "+m.conf,
			"cp -a "+st.Folder+"/my.cnf.d/. "+m.confDir+"/")
	}
	steps = append(append(steps, "systemctl enable --now mariadb"), start...)
	if fileExists(filepath.Join(st.Folder, "all.sql.gz")) {
		steps = append(steps, "# if MariaDB does not start with that folder, every database is also in the dump "+st.Folder+"/all.sql.gz (docs/RECOVERY.md)")
	}
	return steps
}

// apply is the upgrade itself.
func (m *mariadbUpgrade) apply() {
	st, ok := m.readStatus()
	if !ok || st.State != "running" || !st.Kept || filepath.Dir(st.Folder) != m.work {
		log.Print("nothing to do")
		return
	}
	step := func(text string) {
		st.Step = text
		log.Print(text)
		if err := m.writeStatus(st); err != nil {
			log.Printf("status: %v", err)
		}
	}
	finish := func(state, message string) {
		st.State, st.Message, st.Finished = state, message, time.Now().UTC().Format(time.RFC3339)
		if err := m.writeStatus(st); err != nil {
			log.Printf("status: %v", err)
		}
		log.Printf("%s: %s", state, message)
	}
	// The panel comes back whatever happened: without MariaDB it shows its recovery page.
	panel := func() string {
		if !m.panel {
			return ""
		}
		if out, err := m.run(2*time.Minute, "systemctl", "start", "otonod"); err != nil {
			return "; the panel did not start (journalctl -u otonod): " + lastLines(out, 2)
		}
		return ""
	}
	stopped, changed, err := m.change(st, step, func() { st.Opened = time.Now().UTC().Format(time.RFC3339) })
	if err == nil {
		note := panel()
		if m.panel && note == "" && !m.healthy() {
			note = "; the panel does not answer yet (journalctl -u otonod)"
		}
		state := "ok"
		if note != "" {
			state = "failed"
		}
		finish(state, "MariaDB "+st.To+" runs and passed its checks"+note)
		return
	}
	log.Printf("problem: %v", err)
	if errors.Is(err, errMariadbOpen) {
		st.Manual = m.manual(st)
		finish("failed", err.Error()+". Nothing was taken back, because the sites may have saved data since"+panel())
		return
	}
	if stopped {
		step("going back to MariaDB " + st.From)
		if back := m.rollback(st, changed); back != nil {
			st.Manual = m.manual(st)
			finish("failed", err.Error()+"; going back to MariaDB "+st.From+" did not work either: "+back.Error()+panel())
			return
		}
	}
	if changed {
		finish("rolled_back", "MariaDB "+st.From+" runs again with the data from before the upgrade: "+err.Error()+panel())
		return
	}
	_ = os.RemoveAll(st.Folder) // the old server runs on its own data: no copy is needed
	finish("not_applied", "nothing was changed: "+err.Error()+panel())
}

// change does the upgrade, to the point where the sites use the new version. stopped: MariaDB was
// stopped. changed: the packages or the data may be different. opening runs just before the sites
// can write; every error after it is an errMariadbOpen.
func (m *mariadbUpgrade) change(st mariadbUpgradeStatus, step func(string), opening func()) (stopped, changed bool, err error) {
	if m.panel { // on another server, the panel holds its jobs back itself (worker, jobMariadbUpgrade)
		step("stopping the panel")
		if out, err := m.run(3*time.Minute, "systemctl", "stop", "otonod"); err != nil {
			return false, false, errors.New("stop the panel: " + lastLines(out, 2))
		}
		// A job may have started since the checks.
		rows, err := m.sql("", "SELECT COUNT(*) FROM `"+m.panelDB+"`.jobs WHERE status='running' AND type<>'mariadb.upgrade'")
		if err != nil || len(rows) != 1 || rows[0] != "0" {
			return false, false, errors.New("a job of the panel was still running: try again when it is over")
		}
	}
	if err := m.copying(); err != nil {
		return false, false, err
	}
	step("writing a dump of every database")
	if err := m.dump(filepath.Join(st.Folder, "all.sql.gz")); err != nil {
		return false, false, fmt.Errorf("dump: %w", err)
	}
	for from, to := range map[string]string{m.conf: "my.cnf", m.confDir: "my.cnf.d"} {
		if out, err := m.run(time.Minute, "cp", "-a", from, filepath.Join(st.Folder, to)); err != nil {
			return false, false, errors.New("copy of the settings: " + lastLines(out, 2))
		}
	}
	// What the new server must show, counted as late as possible: the sites still work.
	tables, err := m.tables("")
	if err != nil {
		return false, false, err
	}
	raw, _ := json.Marshal(tables)
	if err := os.WriteFile(filepath.Join(st.Folder, "tables.json"), raw, 0600); err != nil {
		return false, false, err
	}

	step("stopping MariaDB: the databases of the sites are offline from here")
	// A full shutdown leaves no log or buffer that the new version would have to understand.
	if _, err := m.sql("", "SET GLOBAL innodb_fast_shutdown=0"); err != nil {
		return false, false, err
	}
	if err := m.stop(); err != nil {
		return true, false, err
	}
	step("copying the data folder")
	half := filepath.Join(st.Folder, "data.part")
	out, err := m.run(6*time.Hour, "cp", "-a", "--reflink=auto", m.data, half)
	if err == nil {
		out, err = m.run(10*time.Minute, "sync", "-f", half)
	}
	if err != nil {
		return true, false, errors.New("copy of the data folder: " + lastLines(out, 2))
	}
	if err := os.Rename(half, filepath.Join(st.Folder, "data")); err != nil { // the name says: complete
		return true, false, err
	}

	step("changing the packages")
	if out, err := m.install(filepath.Join(st.Folder, "new"), false); err != nil {
		return true, true, errors.New("packages: " + lastLines(out, 4))
	}
	if err := m.keepSettings(); err != nil {
		return true, true, err
	}
	step("starting MariaDB " + st.To + ", still closed to the sites")
	file, socket := m.isolated()
	if err := writeFileAtomic(file, []byte("# Otono Panel: a MariaDB upgrade runs. Removed when it ends.\n[mysqld]\nskip-networking\nevent-scheduler=OFF\nsocket="+socket+"\n"), 0644); err != nil {
		return true, true, err
	}
	if err := m.start(); err != nil {
		return true, true, err
	}
	step("upgrading the system tables")
	if out, err := m.run(3*time.Hour, "mariadb-upgrade", "--socket="+socket); err != nil {
		return true, true, errors.New("mariadb-upgrade: " + lastLines(out, 4))
	}
	step("checking the new server")
	err = m.verify(socket, st.To, tables)
	if err == nil && m.panel {
		err = m.panelLogin(socket)
	}
	if err != nil {
		return true, true, err
	}
	if err := m.stop(); err != nil {
		return true, true, err
	}
	opening()
	step(mariadbOpening) // on disk before the file goes: a reboot from here on starts an open server
	err = os.Remove(file)
	if err == nil {
		err = m.start()
	}
	if err == nil {
		err = m.verify("", st.To, tables)
	}
	if err != nil {
		return true, true, fmt.Errorf("%w: %w", errMariadbOpen, err)
	}
	return true, true, nil
}

// stop waits for the process itself: systemd gives up after five minutes, and the full shutdown of
// a large server takes longer. A copy of the files of a running server would be worthless.
func (m *mariadbUpgrade) stop() error {
	pid, _ := m.run(10*time.Second, "systemctl", "show", "-p", "MainPID", "--value", "mariadb")
	out, _ := m.run(15*time.Minute, "systemctl", "stop", "mariadb")
	for range 720 { // an hour
		_, active := m.run(10*time.Second, "systemctl", "is-active", "--quiet", "mariadb")
		_, alive := m.run(10*time.Second, "test", "-d", "/proc/"+pid)
		if active != nil && (pid == "" || pid == "0" || alive != nil) {
			return nil
		}
		m.sleep(5 * time.Second)
	}
	return errors.New("MariaDB did not stop: " + lastLines(out, 2))
}

// start also switches the service on: removing the packages of a version switches it off.
func (m *mariadbUpgrade) start() error {
	_, _ = m.run(time.Minute, "systemctl", "daemon-reload")
	_, _ = m.run(30*time.Second, "systemctl", "reset-failed", "mariadb")
	if out, err := m.run(time.Minute, "systemctl", "enable", "mariadb"); err != nil {
		return errors.New("enable mariadb: " + lastLines(out, 2))
	}
	if _, err := m.run(15*time.Minute, "systemctl", "start", "mariadb"); err != nil {
		journal, _ := m.run(30*time.Second, "journalctl", "-u", "mariadb", "-n", "6", "--no-pager", "-o", "cat")
		return errors.New("MariaDB did not start: " + lastLines(journal, 6))
	}
	return nil
}

// keepSettings puts the administrator's files back: rpm set the changed ones aside when the old
// packages went, and the new packages brought their own.
func (m *mariadbUpgrade) keepSettings() error {
	saved, _ := filepath.Glob(filepath.Join(m.confDir, "*.rpmsave"))
	if fileExists(m.conf + ".rpmsave") {
		saved = append(saved, m.conf+".rpmsave")
	}
	for _, file := range saved {
		if err := os.Rename(file, strings.TrimSuffix(file, ".rpmsave")); err != nil {
			return err
		}
	}
	return nil
}

// verify: the right version answers and every table is there.
func (m *mariadbUpgrade) verify(socket, series string, tables map[string]int) error {
	rows, err := m.sql(socket, "SELECT VERSION()")
	if err != nil {
		return err
	}
	if len(rows) != 1 || mariadbSeries(rows[0]) != series {
		return fmt.Errorf("the server says it is %v, not %s", rows, series)
	}
	now, err := m.tables(socket)
	if err != nil {
		return err
	}
	for db, n := range tables {
		if now[db] < n {
			return fmt.Errorf("the database %s shows %d tables, it had %d", db, now[db], n)
		}
	}
	return nil
}

// rollback brings the old version back. changed is false when the server was only stopped.
func (m *mariadbUpgrade) rollback(st mariadbUpgradeStatus, changed bool) error {
	file, _ := m.isolated()
	if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
		return err
	}
	var tables map[string]int
	raw, err := os.ReadFile(filepath.Join(st.Folder, "tables.json"))
	if err != nil || json.Unmarshal(raw, &tables) != nil {
		return errors.New("the list of tables cannot be read")
	}
	if changed {
		if err := m.stop(); err != nil {
			return err
		}
		// The packages first: their scripts may touch the data folder.
		if _, version, err := m.installed(); err != nil || version != st.From {
			if out, err := m.install(filepath.Join(st.Folder, "old"), false); err != nil {
				return errors.New("old packages: " + lastLines(out, 4))
			}
		}
		if err := os.Rename(m.data, filepath.Join(st.Folder, "data-failed")); err != nil {
			return err
		}
		if err := os.Rename(filepath.Join(st.Folder, "data"), m.data); err != nil {
			return err
		}
		for from, to := range map[string]string{"my.cnf": m.conf, "my.cnf.d/.": m.confDir + "/"} {
			if out, err := m.run(time.Minute, "cp", "-a", st.Folder+"/"+from, to); err != nil {
				return errors.New("settings: " + lastLines(out, 2))
			}
		}
	}
	if err := m.start(); err != nil {
		return err
	}
	// data-failed stays until the administrator deletes the copies.
	return m.verify("", mariadbSeries(st.From), tables)
}

// dumpAllDatabases writes every database, the panel's own and the user table included.
func dumpAllDatabases(file string) error {
	out, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer out.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
	defer cancel()
	cmd := exec.CommandContext(ctx, "mariadb-dump", "--all-databases", "--single-transaction", "--quick", "--routines", "--events", "--hex-blob")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	zip := gzip.NewWriter(out)
	_, copyErr := io.Copy(zip, pipe)
	if copyErr != nil {
		cancel() // a full disk: the dump would wait for its reader
	}
	if err := cmd.Wait(); err != nil && copyErr == nil {
		return fmt.Errorf("mariadb-dump: %v %s", err, lastLines(stderr.String(), 3))
	}
	if err := errors.Join(copyErr, zip.Close(), out.Sync()); err != nil {
		return err
	}
	return dumpComplete(file)
}

// dumpComplete reads the dump back: its checksum, and the line mariadb-dump writes last.
func dumpComplete(file string) error {
	in, err := os.Open(file)
	if err != nil {
		return err
	}
	defer in.Close()
	zip, err := gzip.NewReader(bufio.NewReaderSize(in, 1<<20))
	if err != nil {
		return err
	}
	buf, tail := make([]byte, 1<<20), ""
	for {
		n, err := zip.Read(buf)
		tail += string(buf[:n])
		tail = tail[max(0, len(tail)-200):]
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	if !strings.Contains(tail, "-- Dump completed") {
		return errors.New("the dump is not complete")
	}
	return nil
}

// panelDBLogin signs in as the panel does, before the server opens to anybody.
func panelDBLogin(socket string) error {
	cfg, err := mysql.ParseDSN(panelEnv()["OTONO_DB_DSN"])
	if err != nil {
		return errors.New("the panel's database address cannot be read")
	}
	file, err := os.CreateTemp("", "otono-mariadb-*.cnf") // the password stays off the command line
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	quote := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	_, err = fmt.Fprintf(file, "[client]\nuser=\"%s\"\npassword=\"%s\"\nsocket=\"%s\"\n", quote.Replace(cfg.User), quote.Replace(cfg.Passwd), socket)
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	out, err := runFor(time.Minute, "mariadb", "--defaults-file="+file.Name(), "-N", "-B", cfg.DBName, "-e", "SELECT COUNT(*) FROM users")
	if err != nil || out == "0" {
		return errors.New("the panel cannot read its own database: " + lastLines(out, 2))
	}
	return nil
}

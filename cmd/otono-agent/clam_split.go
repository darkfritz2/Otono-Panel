package main

// ClamAV for the malware scan alone (docs/MALWARE.md): installing it without the mail antivirus, and
// using it on a server with little memory. All signatures together need more than 1 GB; its two large
// files one after the other need 400 and 650 MB, so there clamscan runs twice.

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const (
	clamDatabases  = "/var/lib/clamav"
	clamSplitMaxMB = 800                  // what clamscan may take with one of the two files
	clamSplitMinMB = clamSplitMaxMB + 200 // free memory it is started with
)

// clamParts makes a folder with one folder of signatures for each of the two runs, readable for the
// account clamscan runs as. The signatures are links; each part also gets the other's lists of known
// false alarms, as those of daily speak about main as well.
func clamParts(databases string) (dir string, parts []string, err error) {
	if dir, err = os.MkdirTemp("", "otono-clamdb-"); err != nil {
		return "", nil, err
	}
	defer func() {
		if err != nil {
			os.RemoveAll(dir)
		}
	}()
	if err = os.Chmod(dir, 0755); err != nil {
		return "", nil, err
	}
	files := map[string]string{}
	for _, name := range []string{"main", "daily", "bytecode"} {
		for _, ext := range []string{".cld", ".cvd"} {
			if path := filepath.Join(databases, name+ext); files[name] == "" && fileExists(path) {
				files[name] = path
			}
		}
	}
	if files["main"] == "" || files["daily"] == "" {
		return "", nil, errors.New("ClamAV has no signatures yet")
	}
	for _, part := range [][]string{{"main"}, {"daily", "bytecode"}} {
		folder, other := filepath.Join(dir, part[0]), map[string]string{"main": "daily", "daily": "main"}[part[0]]
		if err = os.Mkdir(folder, 0755); err != nil {
			return "", nil, err
		}
		if err = os.Chmod(folder, 0755); err != nil { // the agent's umask is 0077
			return "", nil, err
		}
		for _, name := range part {
			if files[name] == "" {
				continue
			}
			if err = os.Symlink(files[name], filepath.Join(folder, filepath.Base(files[name]))); err != nil {
				return "", nil, err
			}
		}
		if err = clamExceptions(files[other], folder); err != nil {
			return "", nil, fmt.Errorf("%s: %w", filepath.Base(files[other]), err)
		}
		parts = append(parts, folder)
	}
	return dir, parts, nil
}

// clamExceptions copies the lists of false alarms out of a signature file: a header of 512 bytes and a
// tar archive, packed (.cvd) or not (.cld).
func clamExceptions(database, folder string) error {
	file, err := os.Open(database)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.Seek(512, io.SeekStart); err != nil {
		return err
	}
	in := bufio.NewReader(file)
	archive := tar.NewReader(in)
	if magic, _ := in.Peek(2); string(magic) == "\x1f\x8b" {
		unpacked, err := gzip.NewReader(in)
		if err != nil {
			return err
		}
		archive = tar.NewReader(unpacked)
	}
	for entries := 0; ; entries++ {
		entry, err := archive.Next()
		if err == io.EOF && entries > 0 {
			return nil
		}
		if err != nil {
			return err
		}
		switch filepath.Ext(entry.Name) {
		case ".fp", ".sfp", ".ign", ".ign2":
		default:
			continue
		}
		list, err := io.ReadAll(io.LimitReader(archive, 4<<20))
		if err != nil {
			return err
		}
		path := filepath.Join(folder, filepath.Base(entry.Name))
		if err := os.WriteFile(path, list, 0644); err != nil {
			return err
		}
		if err := os.Chmod(path, 0644); err != nil {
			return err
		}
	}
}

// clamSignatures gets the signatures when there are none yet, and keeps them fresh.
func clamSignatures() error {
	// After a download freshclam loads the file to try it, which takes as much memory as a scan. The files
	// are signed, so a small server does without that.
	values := [][2]string{}
	if total := memTotalBytes(); total > 0 && total < 3000<<20 {
		values = append(values, [2]string{"TestDatabases", "no"})
	}
	if err := configLines("/etc/freshclam.conf", values); err != nil {
		return err
	}
	if !fileExists(clamDatabases+"/main.cvd") && !fileExists(clamDatabases+"/main.cld") {
		if out, err := runFor(4*time.Minute, "freshclam", "--quiet"); err != nil {
			return fmt.Errorf("freshclam: %s", lastLines(out, 3))
		}
	}
	if out, err := runFor(time.Minute, "systemctl", "enable", "--now", "clamav-freshclam"); err != nil {
		return fmt.Errorf("clamav-freshclam: %s", lastLines(out, 2))
	}
	return nil
}

// installMalwareClamAV is the operation malware.clamav.install: ClamAV for the malware scan alone. No
// service of it but the updater stays in memory, and the mail is not touched.
func installMalwareClamAV() (map[string]any, error) {
	if mariadbUpgrading() {
		return nil, errors.New("MariaDB is being upgraded: try again when that is over")
	}
	serverToolMu.Lock()
	err := installScanner([]string{"clamav", "clamav-freshclam"})
	serverToolMu.Unlock() // not for the download: other changes of the server wait for this lock
	if err != nil {
		return nil, err
	}
	if err := clamSignatures(); err != nil {
		return nil, err
	}
	return malwareClamAV()
}

// malwareClamAV is the operation malware.clamav: whether this server can use ClamAV for the malware scan.
func malwareClamAV() (map[string]any, error) {
	_, err := exec.LookPath("clamscan")
	free := memAvailableMB()
	return map[string]any{
		"installed": err == nil, "service": unitActive("clamd@scan"), "updates": unitActive("clamav-freshclam"),
		"signatures": fileExists(clamDatabases+"/main.cvd") || fileExists(clamDatabases+"/main.cld"),
		"freeMb":     free, "needMb": clamSplitMinMB, "twoRuns": free < clamScanMinMB,
	}, nil
}

package main

// ClamAV as a second engine of the malware scan (malware_scan.go). Its signatures need over
// 1 GB of memory, so:
//
//   - clamd running (the mail antivirus): its loaded signatures are used. The agent opens the
//     files itself and sends their content, so clamd needs no right to read the homes;
//   - no clamd, but clamscan installed: only when enough memory is free, as the account user;
//     and never for the short checks of new files;
//   - otherwise it is left out, and the scan says so.

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	clamScanMinMB   = 1800     // free memory clamscan needs, with some left for the server
	clamMaxFile     = 25 << 20 // larger files are not sent to ClamAV
	clamMaxListed   = 50000    // changed files in one clamscan run
	clamMaxFindings = 500
)

var clamNameRE = regexp.MustCompile(`^[\x21-\x7e]{1,120}$`)

// clamFinding is one ClamAV hit on a file below the home.
func clamFinding(home, rel, signature string) (malwareHit, bool) {
	if !clamNameRE.MatchString(signature) {
		return malwareHit{}, false
	}
	file, info, err := openRegular(home + "/" + rel)
	if err != nil {
		return malwareHit{}, false
	}
	defer file.Close()
	h := sha256.New()
	_, _ = io.Copy(h, io.LimitReader(file, quarantineMaxFile))
	// Level stays empty: a signature can be wrong about a customer's document, so ClamAV's
	// word alone never moves a file without a person.
	return malwareHit{Path: b64path(rel), Display: cleanText(home+"/"+rel, 1000), Kind: "malware", Rule: "clamav", Severity: "critical",
		Title: "Malware signature " + signature, Detail: signature, Rules: []string{"clamav"}, SHA256: hex.EncodeToString(h.Sum(nil)), Size: info.Size()}, true
}

// clamScan runs ClamAV over the files the scan is about. engine is "clamd", "clamscan" or ""
// when it did not run to its end; note says why.
func clamScan(username, home string, spec malwareSpec) (hits []malwareHit, engine, note string) {
	deadline := time.Now().Add(time.Duration(spec.Seconds) * time.Second)
	// Which files: those of the recheck list, and unless only those are asked, every file that
	// changed since the last scan.
	each := func(fn func(rel string, open func() (*os.File, error))) error {
		for _, encoded := range spec.Recheck {
			if rel, err := homeRel(encoded); err == nil {
				fn(rel, func() (*os.File, error) { f, _, err := openRegular(home + "/" + rel); return f, err })
			}
		}
		if spec.Only {
			return nil
		}
		return walkPruned(home, malwareMaxFiles, malwareSkipDir, func(e walkEntry) {
			if e.size > 0 && e.size <= clamMaxFile && (spec.Since == 0 || e.ctime >= spec.Since) {
				fn(e.rel, e.open)
			}
		})
	}
	if unitActive("clamd@scan") && fileExists(clamdSock) {
		var failed error
		_, err := withIOPriority("idle", func() (map[string]any, error) {
			return nil, each(func(rel string, open func() (*os.File, error)) {
				if failed != nil || len(hits) >= clamMaxFindings {
					return
				}
				if time.Now().After(deadline) {
					failed = errors.New("the time limit was reached")
					return
				}
				file, err := open()
				if err != nil {
					return
				}
				defer file.Close()
				signature, err := clamdStream(clamdSock, file)
				if err != nil {
					failed = err
				} else if signature != "" {
					if hit, ok := clamFinding(home, rel, signature); ok {
						hits = append(hits, hit)
					}
				}
			})
		})
		if failed == nil {
			failed = err
		}
		if failed != nil {
			return hits, "", "ClamAV stopped: " + cleanText(failed.Error(), 200)
		}
		return hits, "clamd", ""
	}
	if spec.Only {
		return nil, "", "" // a few new files: not worth loading the signatures for
	}
	if _, err := exec.LookPath("clamscan"); err != nil {
		return nil, "", "ClamAV is not installed"
	}
	if mb := memAvailableMB(); mb < clamScanMinMB {
		return nil, "", fmt.Sprintf("ClamAV was left out: %d MB of memory are free, it needs about %d MB", mb, clamScanMinMB)
	}
	args := []string{"--infected", "--no-summary", "--cross-fs=no", "--follow-dir-symlinks=0", "--follow-file-symlinks=0",
		"--max-filesize=25M", "--max-scansize=100M", "--max-files=2000", "--max-recursion=8", "--max-dir-recursion=40"}
	if spec.Since > 0 {
		list, count := bytes.Buffer{}, 0
		if err := each(func(rel string, _ func() (*os.File, error)) {
			if count++; count <= clamMaxListed && !strings.ContainsAny(rel, "\r\n") {
				list.WriteString(home + "/" + rel + "\n")
			}
		}); err != nil {
			return nil, "", "ClamAV stopped: " + cleanText(err.Error(), 200)
		}
		if count > clamMaxListed {
			return nil, "", fmt.Sprintf("ClamAV was left out: more than %d files changed; the next full scan covers them", clamMaxListed)
		}
		if list.Len() == 0 {
			return nil, "clamscan", ""
		}
		path, err := clamFileList(username, list.Bytes())
		if err != nil {
			return nil, "", "ClamAV did not start: " + cleanText(err.Error(), 200)
		}
		defer os.Remove(path)
		args = append(args, "--file-list="+path)
	} else {
		args = append(args, "--recursive", "--exclude-dir=^"+regexp.QuoteMeta(home)+"/(mail|Maildir|\\.otono-quarantine)$", home)
	}
	// As the account user, never root: clamscan parses files the account made. Not in the
	// account's slice: most packages allow less memory than the signatures need.
	out := &cappedBuffer{limit: 1 << 20}
	full := append([]string{"nice", "-n", "19", "ionice", "-c", "3", "/usr/sbin/runuser", "-u", username, "--", "clamscan"}, args...)
	runErr := scopeRun([]string{"--property=MemoryMax=2G", "--property=MemorySwapMax=0", "--property=TasksMax=64", "--property=CPUQuota=50%", "--property=CPUWeight=10", "--property=IOWeight=10"},
		"/", time.Until(deadline)+time.Minute, []string{"HOME=" + home, "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8"}, nil, out, out, full...)
	for _, found := range parseClamscan(out.String(), home) {
		if hit, ok := clamFinding(home, found[0], found[1]); ok {
			hits = append(hits, hit)
		}
	}
	// It exits 1 for infected files and 2 for errors (also one unreadable file). Anything else
	// ended it early (the memory limit): its findings so far are not a full scan.
	var exit *exec.ExitError
	if runErr != nil && (!errors.As(runErr, &exit) || exit.ExitCode() != 1 && exit.ExitCode() != 2) {
		return hits, "", "ClamAV stopped: " + cleanText(runErr.Error(), 200)
	}
	return hits, "clamscan", ""
}

// clamFileList writes the list of files to look at where the account user can read it.
func clamFileList(username string, list []byte) (string, error) {
	account, err := lookupUser(username)
	if err != nil {
		return "", err
	}
	file, err := os.CreateTemp("", "otono-clam-")
	if err != nil {
		return "", err
	}
	_, err = file.Write(list)
	if err == nil {
		err = file.Chown(0, account.gid)
	}
	if err == nil {
		err = file.Chmod(0640)
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(file.Name())
		return "", err
	}
	return file.Name(), nil
}

// parseClamscan reads "path: Name FOUND" lines into [path relative to the home, name].
func parseClamscan(out, home string) [][2]string {
	found := [][2]string{}
	for _, line := range strings.Split(out, "\n") {
		line, hit := strings.CutSuffix(strings.TrimSuffix(line, "\r"), " FOUND")
		i := strings.LastIndex(line, ": ")
		if !hit || i < 0 || len(found) >= clamMaxFindings {
			continue
		}
		if path := filepath.Clean(line[:i]); strings.HasPrefix(path, home+"/") {
			found = append(found, [2]string{strings.TrimPrefix(path, home+"/"), line[i+2:]})
		}
	}
	return found
}

// clamdStream sends one file to clamd (INSTREAM: pieces with their length in front, ended by
// a length of 0) and returns the signature it found, or "".
func clamdStream(socket string, file io.Reader) (string, error) {
	conn, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
	if _, err := conn.Write([]byte("zINSTREAM\x00")); err != nil {
		return "", err
	}
	buf := make([]byte, 4+64<<10)
	for {
		n, readErr := file.Read(buf[4:])
		if n > 0 {
			binary.BigEndian.PutUint32(buf, uint32(n))
			if _, err := conn.Write(buf[:4+n]); err != nil {
				break // over clamd's own size limit it answers and hangs up: read the answer
			}
		}
		if readErr != nil {
			_, _ = conn.Write([]byte{0, 0, 0, 0})
			break
		}
	}
	raw, err := io.ReadAll(io.LimitReader(conn, 4096))
	if err != nil && len(raw) == 0 {
		return "", err
	}
	answer := strings.Trim(string(raw), "\x00\r\n ")
	if signature, ok := strings.CutSuffix(answer, " FOUND"); ok {
		return strings.TrimPrefix(signature, "stream: "), nil
	}
	if strings.HasSuffix(answer, " OK") || strings.Contains(answer, "size limit exceeded") {
		return "", nil // a file over clamd's limit is skipped (docs/MALWARE.md)
	}
	return "", fmt.Errorf("clamd answered %s", strconv.Quote(cleanText(answer, 100)))
}

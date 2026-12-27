package main

// ClamAV as a second engine of the malware scan (malware_scan.go). Its signatures need over
// 1 GB of memory, so:
//
//   - clamd running (the mail antivirus): its loaded signatures are used. The agent opens the
//     files itself and sends their content, so clamd needs no right to read the homes;
//   - no clamd, but clamscan installed: only when enough memory is free, as the account user, and
//     with half of the signatures at a time when it is little (clam_split.go);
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
	clamScanMaxMB   = 1700                // what clamscan may take
	clamScanMinMB   = clamScanMaxMB + 300 // free memory it is started with: some stays for the server
	clamMaxFile     = 25 << 20            // larger files are not sent to ClamAV
	clamMaxListed   = 50000               // changed files in one clamscan run
	clamMaxFindings = 500
	// Files clamd fails on are passed over. That many in a row mean that clamd itself is
	// broken; that many in all, that somebody made them to use up the time.
	clamMaxInRow = 5
	clamMaxFails = 20
)

// clamFileTime is what one file may take in clamd.
var clamFileTime = time.Minute

// errClamSize: the file is beyond one of ClamAV's limits, so ClamAV says nothing about it.
var errClamSize = errors.New("over a size limit of ClamAV")

// errScanLate: the scan used up its time.
var errScanLate = errors.New("the time limit was reached")

// clamLimits is the name ClamAV gives a file it did not look at to the end.
const clamLimits = "Heuristics.Limits.Exceeded"

// clamLoadedRE: the summary clamscan ends with. Without it, or with no signatures loaded, it
// did not do its work, whatever its exit code says.
var clamLoadedRE = regexp.MustCompile(`(?m)^Known viruses: [1-9]`)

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

// clamResult is what ClamAV did.
type clamResult struct {
	hits         []malwareHit
	engine, note string   // clamd, clamscan or "" when neither ran; what there is to say about it
	complete     bool     // it got to its end: the next scan may start from this one's time
	stopped      string   // it started and did not get to its end: why
	late         bool     // ... because its time was over
	unchecked    []string // files asked about (recheck) that it did not look at
}

// clamScan runs ClamAV over the files the scan is about.
func clamScan(username, home string, spec malwareSpec) (r clamResult) {
	deadline := time.Now().Add(time.Duration(spec.Seconds) * time.Second)
	// Which files: those of the recheck list, and unless only those are asked, every file that
	// changed since the last scan.
	recheck := map[string]bool{}
	for _, encoded := range spec.Recheck {
		if rel, err := homeRel(encoded); err == nil {
			recheck[rel] = true
		}
	}
	each := func(fn func(rel string, open func() (*os.File, error))) error {
		for rel := range recheck {
			fn(rel, func() (*os.File, error) { f, _, err := openRegular(home + "/" + rel); return f, err })
		}
		if spec.Only {
			return nil
		}
		return walkPruned(home, malwareMaxFiles, malwareSkipDir, nil, func(e walkEntry) {
			if e.size > 0 && e.size <= clamMaxFile && !recheck[e.rel] && (spec.Since == 0 || e.ctime >= spec.Since) {
				fn(e.rel, e.open)
			}
		})
	}
	passed := 0
	pass := func(rel string) {
		passed++
		if recheck[rel] {
			r.unchecked = append(r.unchecked, b64path(rel))
		}
	}
	keep := func(rel, signature string) {
		if hit, ok := clamFinding(home, rel, signature); ok {
			r.hits = append(r.hits, hit)
		} else {
			pass(rel)
		}
	}
	end := func(err error) clamResult {
		if err != nil {
			r.stopped = cleanText(err.Error(), 200)
			r.note, r.late = "ClamAV stopped: "+r.stopped, errors.Is(err, errScanLate) || errors.Is(err, errRunTimeout)
		} else if r.complete = true; passed > 0 {
			r.note = fmt.Sprintf("ClamAV could not check %d files", passed)
		}
		return r
	}
	if unitActive("clamd@scan") && fileExists(clamdSock) {
		r.engine = "clamd"
		var stop error
		_, err := withIOPriority("idle", func() (map[string]any, error) {
			stop = clamdFiles(clamdSock, deadline, each, pass, keep)
			return nil, nil
		})
		if stop == nil {
			stop = err
		}
		return end(stop)
	}
	if spec.Only {
		return r // a few new files: not worth loading the signatures for
	}
	if _, err := exec.LookPath("clamscan"); err != nil {
		r.note = "ClamAV is not installed"
		return r
	}
	mb := memAvailableMB()
	if mb < clamSplitMinMB {
		r.note = fmt.Sprintf("ClamAV was left out: %d MB of memory are free, it needs about %d MB", mb, clamSplitMinMB)
		return r
	}
	// No image hashes: for them ClamAV unpacks every picture, and one of 100 megapixels breaks the memory limit below.
	args := []string{"--infected", "--scan-image-fuzzy-hash=no", "--cross-fs=no", "--follow-dir-symlinks=0", "--follow-file-symlinks=0", "--alert-exceeds-max=yes",
		"--max-filesize=25M", "--max-scansize=100M", "--max-files=2000", "--max-recursion=8", "--max-dir-recursion=40"}
	list, count := bytes.Buffer{}, 0
	if spec.Since > 0 {
		if err := each(func(rel string, _ func() (*os.File, error)) {
			if count++; strings.ContainsAny(rel, "\r\n") {
				pass(rel)
			} else if count <= clamMaxListed {
				list.WriteString(home + "/" + rel + "\n")
			}
		}); err != nil {
			return end(err)
		}
		if count == 0 {
			r.engine = "clamscan"
			return end(nil)
		}
	}
	if spec.Since > 0 && count <= clamMaxListed {
		path, err := clamFileList(username, list.Bytes())
		if err != nil {
			return end(err)
		}
		defer os.Remove(path)
		args = append(args, "--file-list="+path)
	} else {
		args = append(args, "--recursive", "--exclude-dir=^"+regexp.QuoteMeta(home)+"/(mail|Maildir|\\.otono-quarantine|\\.local/share/containers)$", home)
	}
	limitMB, runs := clamScanMaxMB, [][]string{args}
	if mb < clamScanMinMB { // too little for all signatures at once: one half after the other
		dir, parts, err := clamParts(clamDatabases)
		if err != nil {
			return end(err)
		}
		defer os.RemoveAll(dir)
		limitMB, runs = clamSplitMaxMB, nil
		for _, part := range parts {
			runs = append(runs, append([]string{"--database=" + part}, args...))
		}
	}
	// As the account user, never root: clamscan parses files the account made. Not in the
	// account's slice: most packages allow less memory than the signatures need.
	r.engine = "clamscan"
	hit := map[string]bool{}
	code, limited := 0, 0
	var runErr error
	for _, run := range runs {
		out := &cappedBuffer{limit: 4 << 20}
		full := append([]string{"nice", "-n", "19", "ionice", "-c", "3", "/usr/sbin/runuser", "-u", username, "--", "clamscan"}, run...)
		runErr = scanScope([]string{fmt.Sprintf("--property=MemoryMax=%dM", limitMB), "--property=MemorySwapMax=0", "--property=TasksMax=64", "--property=CPUQuota=50%", "--property=CPUWeight=10", "--property=IOWeight=10"},
			time.Until(deadline)+30*time.Second, []string{"HOME=" + home, "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8"}, nil, out, out, full...)
		found, beyond := parseClamscan(out.String(), home)
		for _, f := range found {
			if !hit[f[0]] {
				hit[f[0]] = true
				keep(f[0], f[1])
			}
		}
		limited = max(limited, beyond) // the same files in both runs
		var exit *exec.ExitError
		ended := 0
		if errors.As(runErr, &exit) {
			ended, runErr = exit.ExitCode(), nil
		}
		if runErr == nil && (ended < 0 || ended > 2 || !clamLoadedRE.MatchString(out.String())) {
			runErr = fmt.Errorf("it ended early (code %d)", ended)
		}
		code = max(code, ended)
		if runErr != nil {
			break
		}
	}
	passed += limited
	// It exits 1 for infected files and 2 for errors, and does not say about every file which:
	// an earlier finding stays open unless all of its work was clean.
	if runErr != nil || code == 2 || limited > 0 {
		r.unchecked = nil
		for rel := range recheck {
			if !hit[rel] {
				r.unchecked = append(r.unchecked, b64path(rel))
			}
		}
	}
	if runErr == nil && len(hit) >= clamMaxFindings {
		runErr = fmt.Errorf("more than %d findings", clamMaxFindings)
	}
	r = end(runErr)
	// Not a reason to start over each night: a file the account user closed to itself stays so.
	if runErr == nil && code == 2 && r.note == "" {
		r.note = "ClamAV could not read some files"
	}
	return r
}

// clamdFiles sends every file of each to clamd: keep gets the infected ones, pass those it said
// nothing about. An error means that it gave up.
func clamdFiles(socket string, deadline time.Time, each func(func(string, func() (*os.File, error))) error, pass func(string), keep func(rel, signature string)) error {
	var stop error
	found, fails, inRow := 0, 0, 0
	err := each(func(rel string, open func() (*os.File, error)) {
		if stop == nil && found >= clamMaxFindings {
			stop = fmt.Errorf("more than %d findings", clamMaxFindings)
		}
		if stop == nil && time.Now().After(deadline) {
			stop = errScanLate
		}
		if stop != nil {
			pass(rel)
			return
		}
		file, err := open()
		if err != nil {
			pass(rel)
			return
		}
		defer file.Close()
		signature, err := clamdStream(socket, file)
		if err != nil {
			pass(rel)
			if !errors.Is(err, errClamSize) {
				if fails, inRow = fails+1, inRow+1; inRow >= clamMaxInRow || fails >= clamMaxFails {
					stop = fmt.Errorf("%d files failed, the last one: %w", fails, err)
				}
			}
			return
		}
		if inRow = 0; signature != "" {
			found++
			keep(rel, signature)
		}
	})
	if stop == nil {
		stop = err
	}
	return stop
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

// parseClamscan reads "path: Name FOUND" lines into [path relative to the home, name], and
// counts the files that were beyond a limit.
func parseClamscan(out, home string) (found [][2]string, limited int) {
	found = [][2]string{}
	for _, line := range strings.Split(out, "\n") {
		line, hit := strings.CutSuffix(strings.TrimSuffix(line, "\r"), " FOUND")
		i := strings.LastIndex(line, ": ")
		if !hit || i < 0 {
			continue
		}
		path, name := filepath.Clean(line[:i]), line[i+2:]
		switch {
		case !strings.HasPrefix(path, home+"/"):
		case strings.HasPrefix(name, clamLimits):
			limited++
		case len(found) < clamMaxFindings:
			found = append(found, [2]string{strings.TrimPrefix(path, home+"/"), name})
		}
	}
	return found, limited
}

// clamdStream sends one file to clamd (INSTREAM: pieces with their length in front, ended by
// a length of 0) and returns the signature it found, or "". errClamSize: it did not look.
func clamdStream(socket string, file io.Reader) (string, error) {
	conn, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(clamFileTime))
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
		if readErr != nil && readErr != io.EOF {
			return "", readErr // a part was not read: the answer would be about another file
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
	if strings.Contains(answer, "size limit exceeded") || strings.HasPrefix(answer, "stream: "+clamLimits) {
		return "", errClamSize
	}
	if signature, ok := strings.CutSuffix(answer, " FOUND"); ok {
		return strings.TrimPrefix(signature, "stream: "), nil
	}
	if strings.HasSuffix(answer, " OK") {
		return "", nil
	}
	return "", fmt.Errorf("clamd answered %s", strconv.Quote(cleanText(answer, 100)))
}

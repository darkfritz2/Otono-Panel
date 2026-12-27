package main

// CSF's own web interface (Security > CSF, docs/FIREWALL_2FA.md). CSF ships it as the Perl module
// ConfigServer::DisplayUI, which its cPanel, DirectAdmin and Webmin front ends call. csf.ui runs
// it once per request through csf_ui.pl; csf.ui.asset hands out its pictures, styles and scripts.
// Both run as root, as in those panels: the page edits csf.conf and runs csf. otonod only lets a
// signed-in administrator reach them.

import (
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

//go:embed csf_ui.pl
var csfUIScript []byte

const (
	csfUIModule = "/usr/local/csf/lib/ConfigServer/DisplayUI.pm"
	csfUIImages = "/usr/local/csf/lib/webmin/csf/images"
	csfUIRunner = "/var/lib/otono/csf-ui.pl"
	// The working folder: DisplayUI writes its charts there, csf.ui.asset serves them back.
	csfUIDir = "/var/lib/otono/csf-ui"
	// Below otonod's 10-minute call deadline; a restart or an RBL check of CSF takes minutes.
	csfUITimeout = 9 * time.Minute
)

var (
	// Path parts start with no dot, so ".." cannot occur.
	csfAssetRE = regexp.MustCompile(`^[A-Za-z0-9_@-][A-Za-z0-9_.@-]*(/[A-Za-z0-9_@-][A-Za-z0-9_.@-]*)*$`)
	csfChartRE = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]*\.(gif|png|jpg|svg)$`)
)

// csfUI: {query, body, remoteAddr}. query and body are URL-encoded form data.
// csfKeepWaiting: a check of port 25 after a page of CSF waits for csfMu.
var csfKeepWaiting atomic.Bool

func csfUI(payload map[string]any) (map[string]any, error) {
	if !fileExists(csfUIModule) {
		return nil, errors.New("CSF is not installed")
	}
	query, _ := payload["query"].(string)
	body, _ := payload["body"].(string)
	remote, _ := payload["remoteAddr"].(string)
	// The query goes into the environment, where one value may hold 128 KiB.
	if len(query) > 64<<10 || len(body) > 4<<20 {
		return nil, errors.New("request too large")
	}
	if _, err := netip.ParseAddr(remote); err != nil {
		return nil, errors.New("invalid remoteAddr")
	}
	if err := os.MkdirAll(csfUIDir, 0o700); err != nil {
		return nil, err
	}
	if _, err := writeFileIfChanged(csfUIRunner, csfUIScript, 0o700); err != nil {
		return nil, err
	}
	cmd := exec.Command("/usr/bin/perl", csfUIRunner)
	cmd.Dir = csfUIDir
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LANG=C.UTF-8",
		"OTONO_CSF_QUERY=" + query, "REMOTE_ADDR=" + remote}
	cmd.Stdin = strings.NewReader(body)
	out, errOut := &cappedBuffer{limit: 32 << 20}, &cappedBuffer{limit: 8 << 10}
	cmd.Stdout, cmd.Stderr = out, errOut
	// On a timeout only perl is stopped, not what it started: killing csf while it loads the rules
	// would leave the firewall half loaded.
	_, err := runCmdFor(cmd, csfUITimeout)
	// The page can save csf.conf without port 25. One check waits at most: a log view asks every
	// few seconds, and each check waits for csfMu, which an install holds for minutes.
	if csfKeepWaiting.CompareAndSwap(false, true) {
		go func() {
			// Free again before the check reads csf.conf: a save that lands during it gets its own.
			csfMu.Lock()
			csfKeepWaiting.Store(false)
			csfMu.Unlock()
			csfKeepSMTP()
		}()
	}
	page := out.String()
	if err != nil && !strings.Contains(page, "\n\n") && !strings.Contains(page, "\r\n\r\n") {
		return nil, fmt.Errorf("CSF's page failed: %v: %s", err, truncate(errOut.String(), 2000))
	}
	// DisplayUI may stop with exit after a message; the page so far is still the answer.
	return map[string]any{"output": page}, nil
}

// csfUIAsset: {path}. "images/<file>" is a file CSF installed for its interface; a bare name is a
// chart DisplayUI drew in csfUIDir. The content comes back in base64.
func csfUIAsset(payload map[string]any) (map[string]any, error) {
	path, _ := payload["path"].(string)
	var full string
	if rest, ok := strings.CutPrefix(path, "images/"); ok && csfAssetRE.MatchString(rest) {
		full = filepath.Join(csfUIImages, rest)
	} else if csfChartRE.MatchString(path) {
		full = filepath.Join(csfUIDir, path)
	} else {
		return nil, errors.New("invalid path")
	}
	f, err := os.OpenFile(full, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("not found")
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("not found")
	}
	data, err := io.ReadAll(io.LimitReader(f, 8<<20))
	if err != nil {
		return nil, err
	}
	return map[string]any{"data": base64.StdEncoding.EncodeToString(data)}, nil
}

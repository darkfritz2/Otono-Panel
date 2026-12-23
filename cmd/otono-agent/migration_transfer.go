package main

// Fetching an account from a remote cPanel server over its UAPI (migration.transfer). The
// administrator gives the account's cPanel user and password (HTTP basic authentication,
// which UAPI accepts on 2083) or an API token. If the account has no full backup in its
// home folder yet (or a fresh one is asked for), the agent starts one
// (Backup::fullbackup_to_homedir), waits until it is complete, and downloads it into
// /var/backups/otono/migrations for the restore.
//
// That can take hours, longer than one agent call may last, so {"action":"start"} runs the
// transfer in the background and {"action":"status"} reports it; the worker polls.
// shortcut: the state lives in the agent's memory, so an agent restart loses a running
// transfer (the worker then starts it again from the beginning, twice at most); keep it on disk if transfers must survive restarts.

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	transferHostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$`)
	transferPortRE = regexp.MustCompile(`^[0-9]{1,5}$`)
	// A full backup in the account's home: backup-12.10.2026_00-15-32_user.tar.gz
	homeBackupFileRE = regexp.MustCompile(`^backup-\d{1,2}\.\d{1,2}\.\d{4}_\d{1,2}-\d{1,2}-\d{1,2}_[a-z][a-z0-9_]*\.tar(\.gz)?$`)
)

// transferBackupWait bounds how long the agent waits for the remote backup to appear or to grow.
const transferBackupWait = 3 * time.Hour

type transferState struct {
	Phase       string `json:"phase"`
	Done        bool   `json:"done"`
	Error       string `json:"error,omitempty"`
	ArchivePath string `json:"archivePath,omitempty"`
	Source      string `json:"source,omitempty"`
	Direct      bool   `json:"direct"` // ArchivePath holds the settings only; the restore copies the rest
	BytesDone   int64  `json:"bytesDone"`
	BytesTotal  int64  `json:"bytesTotal"` // -1 when the server does not say
}

var transfers = struct {
	sync.Mutex
	m map[string]*transferState
}{m: map[string]*transferState{}}

func setTransfer(id string, change func(*transferState)) {
	transfers.Lock()
	defer transfers.Unlock()
	change(transfers.m[id])
}

// migrationTransfer starts a transfer or reports one.
func migrationTransfer(payload map[string]any) (map[string]any, error) {
	id := fmt.Sprint(payload["migrationId"])
	if !regexp.MustCompile(`^[0-9]{1,18}$`).MatchString(id) {
		return nil, errors.New("invalid migration id")
	}
	transfers.Lock()
	state := transfers.m[id]
	if str(payload, "action") == "status" {
		defer transfers.Unlock()
		if state == nil {
			return nil, errors.New("no such transfer in the agent (was it restarted?)")
		}
		snapshot := *state
		if snapshot.Done { // reported once the worker has seen the end
			delete(transfers.m, id)
		}
		raw, _ := json.Marshal(snapshot)
		out := map[string]any{}
		_ = json.Unmarshal(raw, &out)
		return out, nil
	}
	if state != nil && !state.Done {
		transfers.Unlock()
		return map[string]any{"phase": state.Phase}, nil
	}
	fresh := str(payload, "useExisting") != "true"
	// With root's password the account is copied straight over SSH (migration_direct.go).
	if str(payload, "whmUser") == "root" && str(payload, "password") != "" && str(payload, "token") == "" && fresh {
		s, err := newDirectSource(payload)
		if err != nil {
			transfers.Unlock()
			return nil, err
		}
		transfers.m[id] = &transferState{Phase: "reading the account's settings"}
		transfers.Unlock()
		go func() {
			target := filepath.Join(migrationDirs[1], s.account+"-"+time.Now().UTC().Format("20060102T150405Z")+settingsArchiveSuffix)
			err := os.MkdirAll(migrationDirs[1], 0700)
			if err == nil {
				err = s.fetchSettings(target)
			}
			setTransfer(id, func(t *transferState) {
				t.Done, t.Direct, t.ArchivePath = true, true, target
				if err != nil {
					t.Error = err.Error()
				}
			})
		}()
		return map[string]any{"phase": "reading the account's settings"}, nil
	}
	// With a WHM login the account's own token is made when the transfer begins.
	var whm *whmClient
	var err error
	if str(payload, "whmUser") != "" {
		if whm, err = newWHMClient(payload); err != nil {
			transfers.Unlock()
			return nil, err
		}
	}
	c, username, err := newUAPIClient(payload)
	if err != nil {
		transfers.Unlock()
		return nil, err
	}
	transfers.m[id] = &transferState{Phase: "connecting"}
	transfers.Unlock()
	go func() {
		var archive, source string
		var err error
		if whm != nil {
			var token string
			var revoke func()
			if token, revoke, err = whm.accountToken(username, id); err == nil {
				defer revoke()
				c.auth = "cpanel " + username + ":" + token
			}
		}
		if err == nil {
			archive, source, err = runTransfer(id, c, username, fresh)
		}
		setTransfer(id, func(s *transferState) {
			s.Done, s.ArchivePath, s.Source = true, archive, source
			if err != nil {
				s.Error = err.Error()
			}
		})
	}()
	return map[string]any{"phase": "connecting"}, nil
}

type uapiClient struct {
	base, auth string
	home       string // the account's home folder on the cPanel server
	http       *http.Client
}

func newUAPIClient(payload map[string]any) (*uapiClient, string, error) {
	host := str(payload, "host")
	port := str(payload, "port")
	username := str(payload, "cpanelUser")
	password := str(payload, "password")
	token := str(payload, "token")
	if port == "" {
		port = "2083"
	}
	if !transferHostRE.MatchString(host) || !transferPortRE.MatchString(port) || !cpmoveRootRE.MatchString("cpmove-"+username) {
		return nil, "", errors.New("host, port or cPanel user is not valid")
	}
	if password == "" && token == "" {
		return nil, "", errors.New("a password or an API token is required")
	}
	c := &uapiClient{base: "https://" + host + ":" + port}
	if token != "" {
		c.auth = "cpanel " + username + ":" + token
	} else {
		c.auth = "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
	}
	tlsConfig, err := transferTLS(payload)
	if err != nil {
		return nil, "", err
	}
	c.http = &http.Client{
		Transport:     &http.Transport{TLSClientConfig: tlsConfig, ResponseHeaderTimeout: 2 * time.Minute},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c, username, nil
}

// transferTLS checks the server before the login is sent: against the system's certificate
// authorities, or, for a server with a self-signed certificate (common on cPanel) or one
// reached by IP address, against the SHA-256 fingerprint the administrator gave.
//
// insecure takes any certificate: the administrator ticked it for this server. A fingerprint wins.
func transferTLS(payload map[string]any) (*tls.Config, error) {
	fingerprint := str(payload, "certSha256")
	if insecure, _ := payload["insecure"].(bool); insecure && fingerprint == "" {
		return &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}, nil
	}
	if fingerprint == "" {
		return &tls.Config{MinVersion: tls.VersionTLS12}, nil
	}
	want, err := hex.DecodeString(strings.ReplaceAll(fingerprint, ":", ""))
	if err != nil || len(want) != sha256.Size {
		return nil, errors.New("the certificate fingerprint must be a SHA-256 fingerprint (64 hex digits)")
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // VerifyConnection replaces the check, resumed sessions included
		VerifyConnection: func(cs tls.ConnectionState) error {
			got := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if !bytes.Equal(got[:], want) {
				return fmt.Errorf("the server's certificate does not match the given fingerprint (it has %X)", got)
			}
			return nil
		},
	}, nil
}

// transferTLSError names the fingerprint of a certificate the system does not trust, so the
// administrator can compare it with the server's own before allowing it.
func transferTLSError(err error) error {
	var bad *tls.CertificateVerificationError
	if !errors.As(err, &bad) || len(bad.UnverifiedCertificates) == 0 {
		return err
	}
	return fmt.Errorf("the server's certificate is not trusted (%v); the login was not sent. Its SHA-256 fingerprint is %X: compare it with the certificate on that server, then start the transfer again with the fingerprint, or with Accept an untrusted certificate",
		bad.Err, sha256.Sum256(bad.UnverifiedCertificates[0].Raw))
}

// call runs one UAPI function and decodes its data into out.
func (c *uapiClient) call(module, function string, args url.Values, out any) error {
	req, _ := http.NewRequest("GET", c.base+"/execute/"+module+"/"+function+"?"+args.Encode(), nil)
	req.Header.Set("Authorization", c.auth)
	resp, err := c.http.Do(req)
	if err != nil {
		return transferTLSError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return errors.New("the cPanel server refused the login (check the user and password or token)")
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("cPanel API %s::%s: HTTP %d", module, function, resp.StatusCode)
	}
	var envelope struct {
		Status int             `json:"status"`
		Errors []string        `json:"errors"`
		Data   json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&envelope); err != nil {
		return fmt.Errorf("cPanel API %s::%s: %v", module, function, err)
	}
	if envelope.Status != 1 {
		return fmt.Errorf("cPanel API %s::%s: %s", module, function, strings.Join(envelope.Errors, "; "))
	}
	if out != nil && len(envelope.Data) > 0 {
		return json.Unmarshal(envelope.Data, out)
	}
	return nil
}

type homeBackup struct {
	size     int64
	fullPath string
}

// homeBackups lists the full backups in the account's home folder.
func (c *uapiClient) homeBackups() (map[string]homeBackup, error) {
	if c.home == "" {
		var info struct {
			Home string `json:"home"`
		}
		if err := c.call("Variables", "get_user_information", url.Values{"name": {"home"}}, &info); err != nil {
			return nil, err
		}
		if !strings.HasPrefix(info.Home, "/") {
			return nil, errors.New("the cPanel server did not report the account's home folder")
		}
		c.home = info.Home
	}
	var files []struct {
		File     string `json:"file"`
		FullPath string `json:"fullpath"`
		Size     any    `json:"size"`
	}
	if err := c.call("Fileman", "list_files", url.Values{"dir": {c.home}, "types": {"file"}}, &files); err != nil {
		return nil, err
	}
	out := map[string]homeBackup{}
	for _, f := range files {
		if homeBackupFileRE.MatchString(f.File) {
			var size int64
			fmt.Sscan(fmt.Sprint(f.Size), &size)
			full := f.FullPath
			if full == "" {
				full = strings.TrimSuffix(c.home, "/") + "/" + f.File
			}
			out[f.File] = homeBackup{size: size, fullPath: full}
		}
	}
	return out, nil
}

func runTransfer(id string, c *uapiClient, username string, fresh bool) (string, string, error) {
	before, err := c.homeBackups()
	if err != nil {
		return "", "", err
	}
	file := ""
	if !fresh {
		for name := range before {
			if name > file {
				file = name
			}
		}
	}
	if file == "" {
		setTransfer(id, func(s *transferState) { s.Phase = "backing up on the cPanel server" })
		if err := c.call("Backup", "fullbackup_to_homedir", url.Values{}, nil); err != nil {
			return "", "", err
		}
		// The new file appears at once and grows while the backup runs: it is complete when
		// its size has not changed for two minutes.
		deadline := time.Now().Add(transferBackupWait)
		var size int64 = -1
		var stableSince time.Time
		for {
			if time.Now().After(deadline) {
				return "", "", errors.New("the backup on the cPanel server did not grow for 3 hours")
			}
			time.Sleep(30 * time.Second)
			now, err := c.homeBackups()
			if err != nil {
				continue
			}
			for name, b := range now {
				if _, old := before[name]; old {
					continue
				}
				if name != file || b.size != size {
					file, size, stableSince = name, b.size, time.Now()
					deadline = time.Now().Add(transferBackupWait)
					setTransfer(id, func(s *transferState) { // cPanel names no total
						s.Phase = fmt.Sprintf("backing up on the cPanel server: %d MB so far", size>>20)
					})
				}
			}
			if file != "" && size > 0 && time.Since(stableSince) >= 2*time.Minute {
				break
			}
		}
	}
	setTransfer(id, func(s *transferState) { s.Phase = "downloading " + file })
	listing, err := c.homeBackups()
	if err != nil {
		return "", "", err
	}
	found, ok := listing[file]
	if !ok {
		return "", "", errors.New("the backup file disappeared from the cPanel server")
	}
	// cPanel's file download path; it takes the file's full path.
	req, _ := http.NewRequest("GET", c.base+"/download?skipencode=1&file="+url.QueryEscape(found.fullPath), nil)
	req.Header.Set("Authorization", c.auth)
	resp, err := c.http.Do(req)
	if err != nil {
		return "", "", transferTLSError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", "", fmt.Errorf("cPanel download HTTP %d", resp.StatusCode)
	}
	dir := migrationDirs[1]
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", "", err
	}
	var fs syscall.Statfs_t
	if syscall.Statfs(dir, &fs) == nil && int64(fs.Bavail)*int64(fs.Bsize) < resp.ContentLength+1<<30 {
		return "", "", fmt.Errorf("not enough disk space in %s for the %d MB backup (1 GB must stay free)", dir, resp.ContentLength>>20)
	}
	target := filepath.Join(dir, username+"-"+time.Now().UTC().Format("20060102T150405Z")+".tar.gz")
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", "", err
	}
	defer out.Close()
	setTransfer(id, func(s *transferState) { s.BytesTotal = resp.ContentLength })
	clock := newCopyClock()
	stop := clock.guard(copyQuiet, nil, func() { resp.Body.Close() })
	_, err = io.Copy(io.MultiWriter(out, &countWriter{id: id}), clockReader{resp.Body, clock})
	if why := stop(); why != nil && err != nil {
		err = fmt.Errorf("download %s: %w", file, why)
	}
	if err != nil {
		_ = os.Remove(target)
		return "", "", err
	}
	return target, file, nil
}

// countWriter reports download progress to the transfer state.
type countWriter struct {
	id string
	n  int64
}

func (w *countWriter) Write(p []byte) (int, error) {
	w.n += int64(len(p))
	n := w.n
	setTransfer(w.id, func(s *transferState) { s.BytesDone = n })
	return len(p), nil
}

package main

// GPG keys of an account, kept in <home>/.gnupg. gpg always runs as the account user
// (runuser), never as root, and key material and passphrases go through stdin only.

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// gpgBusy allows one gpg call per account at a time.
var gpgBusy sync.Map

var (
	gpgFingerprintRE = regexp.MustCompile(`^[0-9A-F]{40}([0-9A-F]{24})?$`)
	gpgNameRE        = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} .,'()-]{0,99}$`)
)

// gpgRun runs gpg as the account user with stdin and returns its output.
func gpgRun(username, home, stdin string, timeout time.Duration, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	gnupg := home + "/.gnupg"
	full := append([]string{"-u", username, "--", "/usr/bin/gpg", "--homedir", gnupg, "--batch", "--no-tty", "--yes"}, args...)
	cmd := exec.CommandContext(ctx, "runuser", full...)
	// gpg and its agent are runuser's children: on timeout kill the whole group, and stop
	// waiting for pipes they may still hold.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	cmd.Env = []string{"HOME=" + home, "GNUPGHOME=" + gnupg, "PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.Dir = home
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// gpgAccount checks the account and prepares ~/.gnupg (0700, owned by the user).
func gpgAccount(payload map[string]any) (string, string, error) {
	username := str(payload, "username")
	home := str(payload, "homeDir")
	if err := panelUserHome(username, home); err != nil {
		return "", "", err
	}
	if !accountActive(username) {
		return "", "", errors.New("the account is suspended")
	}
	// mkdir as the user, so a planted symlink in the home cannot redirect a root write.
	if out, err := exec.Command("runuser", "-u", username, "--", "/usr/bin/mkdir", "-p", "-m", "0700", home+"/.gnupg").CombinedOutput(); err != nil {
		return "", "", fmt.Errorf("~/.gnupg: %s", strings.TrimSpace(string(out)))
	}
	if _, busy := gpgBusy.LoadOrStore(username, true); busy {
		return "", "", errors.New("another key operation is running; try again shortly")
	}
	return username, home, nil
}

// gpgKill stops the gpg-agent a call started, so no process of the account stays behind.
func gpgKill(username, home string) {
	_, _ = exec.Command("runuser", "-u", username, "--", "/usr/bin/gpgconf", "--homedir", home+"/.gnupg", "--kill", "gpg-agent").CombinedOutput()
}

// gpgKeys lists the account's public keys and marks those that have a secret key.
func gpgKeys(payload map[string]any) (map[string]any, error) {
	username, home, err := gpgAccount(payload)
	if err != nil {
		return nil, err
	}
	defer gpgBusy.Delete(username)
	secret := map[string]bool{}
	if out, err := gpgRun(username, home, "", time.Minute, "--with-colons", "--fixed-list-mode", "--list-secret-keys"); err == nil {
		fpr := false
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Split(line, ":")
			if fields[0] == "sec" {
				fpr = true
				continue
			}
			if fields[0] == "fpr" && fpr && len(fields) > 9 {
				secret[fields[9]] = true
				fpr = false
			}
		}
	}
	out, err := gpgRun(username, home, "", time.Minute, "--with-colons", "--fixed-list-mode", "--list-keys")
	if err != nil && !strings.Contains(out, "No public key") && strings.TrimSpace(out) != "" && !strings.Contains(out, "trustdb") {
		return nil, fmt.Errorf("gpg: %s", lastLines(out, 2))
	}
	keys := []map[string]any{}
	var current map[string]any
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Split(line, ":")
		switch {
		case fields[0] == "pub" && len(fields) > 6:
			current = map[string]any{"algorithm": fields[3], "bits": fields[2], "created": fields[5], "expires": fields[6], "validity": fields[1], "uids": []string{}}
			keys = append(keys, current)
		case fields[0] == "fpr" && current != nil && current["fingerprint"] == nil && len(fields) > 9:
			current["fingerprint"] = fields[9]
			current["secret"] = secret[fields[9]]
		case fields[0] == "uid" && current != nil && len(fields) > 9:
			current["uids"] = append(current["uids"].([]string), fields[9])
		}
	}
	gpgKill(username, home)
	return map[string]any{"items": keys}, nil
}

// gpgImport imports an ASCII-armored key.
func gpgImport(payload map[string]any) (map[string]any, error) {
	armored := str(payload, "armored")
	if len(armored) > 1<<20 || !strings.Contains(armored, "-----BEGIN PGP") {
		return nil, errors.New("paste an ASCII-armored key (-----BEGIN PGP ...)")
	}
	username, home, err := gpgAccount(payload)
	if err != nil {
		return nil, err
	}
	defer gpgBusy.Delete(username)
	out, err := gpgRun(username, home, armored, time.Minute, "--import", "--import-options", "import-minimal")
	gpgKill(username, home)
	if err != nil {
		return nil, fmt.Errorf("import: %s", lastLines(out, 3))
	}
	return map[string]any{"imported": true, "output": lastLines(out, 4)}, nil
}

// gpgGenerate creates a key pair protected by the given passphrase.
func gpgGenerate(payload map[string]any) (map[string]any, error) {
	name := strings.TrimSpace(str(payload, "name"))
	email := strings.ToLower(strings.TrimSpace(str(payload, "email")))
	passphrase, _ := payload["passphrase"].(string) // not str(): spaces are part of it
	if !gpgNameRE.MatchString(name) {
		return nil, errors.New("invalid name")
	}
	if !validMailAddress(email) {
		return nil, errors.New("invalid email address")
	}
	if len(passphrase) < 8 || len(passphrase) > 256 || strings.ContainsAny(passphrase, "\r\n") {
		return nil, errors.New("the passphrase must be 8 to 256 characters on one line")
	}
	expire := str(payload, "expire")
	if expire == "" {
		expire = "2y"
	}
	if expire != "1y" && expire != "2y" && expire != "5y" && expire != "never" {
		return nil, errors.New("expire must be 1y, 2y, 5y or never")
	}
	username, home, err := gpgAccount(payload)
	if err != nil {
		return nil, err
	}
	defer gpgBusy.Delete(username)
	// "default default": gpg's default algorithms (Ed25519/Curve25519, or RSA under a
	// system crypto policy such as RHEL's).
	// 50 s: under otonod's 60 s write timeout; keys take a few seconds.
	out, err := gpgRun(username, home, passphrase+"\n", 50*time.Second, "--pinentry-mode", "loopback", "--passphrase-fd", "0",
		"--quick-generate-key", name+" <"+email+">", "default", "default", expire)
	gpgKill(username, home)
	if err != nil {
		return nil, fmt.Errorf("generate: %s", lastLines(out, 3))
	}
	return map[string]any{"generated": true, "uid": name + " <" + email + ">"}, nil
}

// gpgExport returns one public key, ASCII-armored.
func gpgExport(payload map[string]any) (map[string]any, error) {
	fingerprint := strings.ToUpper(str(payload, "fingerprint"))
	if !gpgFingerprintRE.MatchString(fingerprint) {
		return nil, errors.New("invalid fingerprint")
	}
	username, home, err := gpgAccount(payload)
	if err != nil {
		return nil, err
	}
	defer gpgBusy.Delete(username)
	// Public keys only: secret keys never leave the server through the panel.
	out, err := gpgRun(username, home, "", time.Minute, "--armor", "--export", fingerprint)
	gpgKill(username, home)
	if err != nil || !strings.Contains(out, "BEGIN PGP PUBLIC KEY BLOCK") {
		return nil, errors.New("key not found")
	}
	return map[string]any{"fingerprint": fingerprint, "armored": out[strings.Index(out, "-----BEGIN"):]}, nil
}

// gpgDelete removes a key, its secret part included.
func gpgDelete(payload map[string]any) (map[string]any, error) {
	fingerprint := strings.ToUpper(str(payload, "fingerprint"))
	if !gpgFingerprintRE.MatchString(fingerprint) {
		return nil, errors.New("invalid fingerprint")
	}
	username, home, err := gpgAccount(payload)
	if err != nil {
		return nil, err
	}
	defer gpgBusy.Delete(username)
	// --delete-secret-and-public-key needs the fingerprint in batch mode; it also removes a public-only key.
	out, err := gpgRun(username, home, "", time.Minute, "--delete-secret-and-public-key", fingerprint)
	if err != nil {
		out, err = gpgRun(username, home, "", time.Minute, "--delete-keys", fingerprint)
	}
	gpgKill(username, home)
	if err != nil {
		return nil, fmt.Errorf("delete: %s", lastLines(out, 2))
	}
	return map[string]any{"deleted": fingerprint}, nil
}

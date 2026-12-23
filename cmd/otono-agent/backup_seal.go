package main

// Encrypted copies that leave the server (docs/BACKUPS.md, Encryption). Every one is AES-256-CBC
// (openssl enc) with a MAC beside it. Account archives use the server's backup.key, which the panel
// backup brings back. The panel backup itself cannot: after a lost server that key is inside the copy
// to open. It uses the recovery key, which the administrator keeps outside the server.

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	sealedSuffix = ".enc"
	// homeBackupArchives are the account's own backups (backup_home.go). They stay out of the server's
	// copies of the home: each holds the whole home again. Other files in ~/backups are copied.
	homeBackupArchives = "backups/backup-*.tar.gz"
)

// panelSealKeyPath holds the recovery key while the panel backup is encrypted; a var for tests.
var panelSealKeyPath = "/etc/otono/panel-backup.key"

// sealFile writes in, encrypted with the key file, as out and its MAC.
func sealFile(clock *copyClock, in, out, keyPath string) error {
	if msg, err := copyOutput(clock, copyQuiet, "openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-salt", "-pass", "file:"+keyPath, "-in", in, "-out", out); err != nil {
		_ = os.Remove(out)
		return fmt.Errorf("encrypt: %s", strings.TrimSpace(string(msg)))
	}
	_ = os.Chmod(out, 0600)
	if err := writeBackupMAC(out, keyPath); err != nil {
		_ = os.Remove(out)
		return err
	}
	return nil
}

// openSealed decrypts sealed as out. The MAC beside it comes first: a file without one, or that this key
// did not make, is not decrypted.
func openSealed(clock *copyClock, sealed, out, keyPath string) error {
	if !fileExists(backupMACPath(sealed)) {
		return errors.New("its .hmac file is missing: whether the copy was changed cannot be checked")
	}
	if _, err := verifyBackupMAC(sealed, keyPath); err != nil {
		return err
	}
	if msg, err := copyOutput(clock, copyQuiet, "openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-pass", "file:"+keyPath, "-in", sealed, "-out", out); err != nil {
		_ = os.Remove(out)
		return fmt.Errorf("decrypt: %s", strings.TrimSpace(string(msg)))
	}
	return os.Chmod(out, 0600)
}

// recoveryKey brings a typed key into the form it was shown in, or "" when it is none.
func recoveryKey(typed string) string {
	key := strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, strings.ToUpper(typed))
	if raw, err := base32.StdEncoding.DecodeString(key); err != nil || len(raw) != 20 {
		return ""
	}
	parts := []string{}
	for i := 0; i < len(key); i += 4 {
		parts = append(parts, key[i:i+4])
	}
	return strings.Join(parts, "-")
}

// writeRecoveryKey stores a typed recovery key in folder for one call.
func writeRecoveryKey(folder, typed string) (string, error) {
	key := recoveryKey(typed)
	if key == "" {
		return "", errors.New("the recovery key is 32 letters and digits in groups of 4: check it")
	}
	path := filepath.Join(folder, ".recovery-key")
	return path, writeFileAtomic(path, []byte(key+"\n"), 0600)
}

// panelBackupKey is the op panel.backup.key: status, create (a new recovery key, shown this once) and
// remove. The copies on this server stay as they are; what is uploaded from now on follows.
func panelBackupKey(payload map[string]any) (map[string]any, error) {
	switch str(payload, "action") {
	case "status":
		out := map[string]any{"encrypted": fileExists(panelSealKeyPath)}
		if key, err := panelSignKey(); err != nil {
			out["signError"] = err.Error()
		} else {
			out["fingerprint"] = signFingerprint(key.Public().(ed25519.PublicKey))
		}
		return out, nil
	case "create":
		raw := make([]byte, 20)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		key := recoveryKey(base32.StdEncoding.EncodeToString(raw))
		panelBackupMu.Lock()
		defer panelBackupMu.Unlock()
		if err := writeFileAtomic(panelSealKeyPath, []byte(key+"\n"), 0600); err != nil {
			return nil, err
		}
		return map[string]any{"encrypted": true, "key": key}, nil
	case "remove":
		panelBackupMu.Lock()
		defer panelBackupMu.Unlock()
		if err := os.Remove(panelSealKeyPath); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		return map[string]any{"encrypted": false}, nil
	}
	return nil, errors.New("unknown action")
}

// sealPanelCopy encrypts the packed panel backup when there is a recovery key, signs it otherwise, and
// returns the file to upload. The caller holds panelBackupMu.
func sealPanelCopy(file string, pack func() error) (string, error) {
	sealed := file + sealedSuffix
	if !fileExists(panelSealKeyPath) {
		if !fileExists(file) {
			_ = os.Remove(backupMACPath(file)) // of a file from before
			if err := pack(); err != nil {
				return "", err
			}
		}
		return file, signPanelCopy(file)
	}
	if fileExists(backupMACPath(sealed)) {
		if _, err := verifyBackupMAC(sealed, panelSealKeyPath); err == nil {
			return sealed, nil
		}
	}
	if !fileExists(file) { // or sealed with a key from before
		if err := pack(); err != nil {
			return "", err
		}
	}
	if err := sealFile(newCopyClock(), file, sealed, panelSealKeyPath); err != nil {
		return "", err
	}
	_ = os.Remove(backupMACPath(file))
	return sealed, os.Remove(file)
}

// checkPanelStamp refuses a panel copy under another copy's name: an old one must not pass for the
// newest.
func checkPanelStamp(path, stamp string) error {
	raw, found := archiveMember(path, "manifest.json", 64<<10, 0)
	var m struct{ Created string }
	if !found || json.Unmarshal([]byte(raw), &m) != nil {
		return errors.New("not a panel backup, or it is damaged")
	}
	if m.Created != stamp {
		return fmt.Errorf("this copy was made at %q, not when its name says", m.Created)
	}
	return nil
}

// openBackupCommand is "otono-agent backup-open <copy>.enc", as root over SSH: checks and decrypts a
// copy beside itself. It asks for the recovery key of a panel backup.
func openBackupCommand(sealed string, in io.Reader) (string, error) {
	out, ok := strings.CutSuffix(sealed, sealedSuffix)
	if !ok {
		return "", errors.New("not an encrypted copy (.enc)")
	}
	if _, err := os.Lstat(out); err == nil {
		return "", errors.New(out + " exists already")
	}
	key := backupKeyPath
	if strings.HasPrefix(filepath.Base(sealed), "otono-panel-") {
		fmt.Fprint(os.Stderr, "Recovery key: ")
		typed, err := bufio.NewReader(in).ReadString('\n')
		if err != nil && err != io.EOF {
			return "", err
		}
		dir, err := os.MkdirTemp("", "otono-key-")
		if err != nil {
			return "", err
		}
		defer os.RemoveAll(dir)
		if key, err = writeRecoveryKey(dir, typed); err != nil {
			return "", err
		}
	}
	return out, openSealed(newCopyClock(), sealed, out, key)
}

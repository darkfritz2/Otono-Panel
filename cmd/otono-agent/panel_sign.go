package main

// The signature of an unencrypted panel backup (docs/BACKUPS.md, Signature). Whoever can write to a
// destination could change the copy there, and a restore of it runs as root. The signature is only
// proof against a fingerprint that comes from somewhere else than the destination: the administrator
// notes it while the server works, and types it at the restore. The fingerprint is not a secret.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// panelSignKeyPath holds the signing key of this server. It is not in the backup: a copy that brings
// the key along could be changed and signed again. A var for tests.
var panelSignKeyPath = "/etc/otono/panel-sign.key"

var panelSignMu sync.Mutex

// panelSignKey reads the signing key and makes it when there is none.
func panelSignKey() (ed25519.PrivateKey, error) {
	panelSignMu.Lock()
	defer panelSignMu.Unlock()
	raw, err := os.ReadFile(panelSignKeyPath)
	if err == nil {
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, errors.New(panelSignKeyPath + " is damaged: remove it, and a new one is made with another fingerprint")
		}
		return ed25519.NewKeyFromSeed(seed), nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return key, writeFileAtomic(panelSignKeyPath, []byte(base64.StdEncoding.EncodeToString(key.Seed())+"\n"), 0600)
}

// signFingerprint is what the administrator compares: 128 bits of the public key's SHA-256.
func signFingerprint(public ed25519.PublicKey) string {
	sum := sha256.Sum256(public)
	text := hex.EncodeToString(sum[:16])
	parts := []string{}
	for i := 0; i < len(text); i += 4 {
		parts = append(parts, text[i:i+4])
	}
	return strings.Join(parts, "-")
}

// typedFingerprint brings a typed fingerprint into the form it was shown in, or "" when it is none.
func typedFingerprint(typed string) string {
	text := strings.NewReplacer("-", "", " ", "", ":", "", "\t", "", "\n", "", "\r", "").Replace(strings.ToLower(typed))
	if raw, err := hex.DecodeString(text); err != nil || len(raw) != 16 {
		return ""
	}
	parts := []string{}
	for i := 0; i < len(text); i += 4 {
		parts = append(parts, text[i:i+4])
	}
	return strings.Join(parts, "-")
}

// panelSignMessage is what is signed: the content, and the name, or an old copy could pass for the
// newest.
func panelSignMessage(path, name string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return nil, err
	}
	return []byte("otono-panel-backup\n" + name + "\n" + hex.EncodeToString(hash.Sum(nil)) + "\n"), nil
}

// signPanelCopy writes the signature beside an unencrypted copy, in the place an encrypted one has its
// MAC: uploads, lists and deletes at a destination take that file along already.
func signPanelCopy(file string) error {
	if fileExists(backupMACPath(file)) {
		return nil
	}
	key, err := panelSignKey()
	if err != nil {
		return err
	}
	message, err := panelSignMessage(file, filepath.Base(file))
	if err != nil {
		return err
	}
	line := fmt.Sprintf("ed25519 %s %s\n", hex.EncodeToString(key.Public().(ed25519.PublicKey)), hex.EncodeToString(ed25519.Sign(key, message)))
	return writeFileAtomic(backupMACPath(file), []byte(line), 0600)
}

// checkPanelSignature checks the copy at path, called name at the destination, against the signature
// file and the typed fingerprint.
func checkPanelSignature(path, name, signature, typed string) error {
	want := typedFingerprint(typed)
	if want == "" {
		return errors.New("the fingerprint is 32 digits and letters a to f in groups of 4: check it")
	}
	raw, err := os.ReadFile(signature)
	if err != nil {
		return err
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 3 || fields[0] != "ed25519" {
		return errors.New(name + ": its signature file cannot be read")
	}
	public, err1 := hex.DecodeString(fields[1])
	signed, err2 := hex.DecodeString(fields[2])
	if err1 != nil || err2 != nil || len(public) != ed25519.PublicKeySize {
		return errors.New(name + ": its signature file cannot be read")
	}
	if got := signFingerprint(public); got != want {
		return fmt.Errorf("%s was signed by another server (%s), or the fingerprint is not the old server's: nothing was restored", name, got)
	}
	message, err := panelSignMessage(path, name)
	if err != nil {
		return err
	}
	if !ed25519.Verify(public, message, signed) {
		return errors.New(name + " was changed after it was signed: nothing was restored")
	}
	return nil
}

package main

// The parts of an account's move to another server that only the agent can do
// (internal/worker/transfer.go): the mail kept for the suspended old copy goes to the new
// server, and the DKIM key goes along, so the published record stays right.

import (
	"archive/tar"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// accountTransferCheck refuses an account whose user, home, databases or database users exist here
// already. After it, all of that name belongs to the move, and a move that fails may delete it.
func accountTransferCheck(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil || !usernameRE.MatchString(username) {
		return nil, errors.New("invalid account")
	}
	var unknown user.UnknownUserError
	if _, err := user.Lookup(username); err == nil {
		return nil, fmt.Errorf("the Linux user %s exists on the new server", username)
	} else if !errors.As(err, &unknown) {
		return nil, err
	}
	if _, err := os.Lstat(home); !os.IsNotExist(err) {
		return nil, fmt.Errorf("the folder %s exists on the new server", home)
	}
	for _, name := range stringList(payload["databases"]) {
		if !databaseIdent(name) {
			return nil, fmt.Errorf("invalid database name %q", name)
		}
		if databaseExists(name) {
			return nil, fmt.Errorf("the database %s exists on the new server", name)
		}
	}
	for _, name := range stringList(payload["databaseUsers"]) {
		if exists, err := dbUserAnywhere(name); err != nil {
			return nil, err
		} else if exists {
			return nil, fmt.Errorf("the database user %s exists on the new server", name)
		}
	}
	return map[string]any{"free": true}, nil
}

// spoolTakenPath has the names of the last messages taken from the old server.
func spoolTakenPath(username string) string {
	return filepath.Join(suspendDir, "taken", username+".json")
}

// spoolNameRE is the form of a kept message's file name (writeSpooled).
var spoolNameRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]{0,120}$`)

// spoolBatch is how much mail one archive takes; the rest goes with the next one.
const spoolBatch = 256 << 20

// mailSpoolPack puts an account's kept mail in one archive for the panel to copy. The messages
// stay until mailSpoolDrop.
func mailSpoolPack(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid account")
	}
	dir := suspendSpoolDir(username)
	entries, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	names, size := []string{}, int64(0)
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || !spoolNameRE.MatchString(e.Name()) {
			continue // a message still being written has a name with a leading dot
		}
		if size += info.Size(); size > spoolBatch && len(names) > 0 {
			break
		}
		names = append(names, e.Name())
	}
	if len(names) == 0 {
		return map[string]any{"count": 0}, nil
	}
	if err := os.MkdirAll(migrationDirs[1], 0700); err != nil {
		return nil, err
	}
	archive := filepath.Join(migrationDirs[1], "fetched-mail-"+username+"-"+time.Now().UTC().Format("20060102T150405.000000000Z")+".tar")
	out, err := os.OpenFile(archive, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(out)
	for _, name := range names {
		var raw []byte
		if raw, err = os.ReadFile(filepath.Join(dir, name)); err != nil {
			break
		}
		if err = tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(raw))}); err != nil {
			break
		}
		if _, err = tw.Write(raw); err != nil {
			break
		}
	}
	if err == nil {
		err = tw.Close()
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(archive)
		return nil, err
	}
	return map[string]any{"count": len(names), "names": names, "archivePath": archive, "more": len(names) < len(entries)}, nil
}

// mailSpoolDrop removes the messages the other server has taken.
func mailSpoolDrop(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid account")
	}
	for _, name := range stringList(payload["names"]) {
		if !spoolNameRE.MatchString(name) {
			return nil, errors.New("invalid message name")
		}
		if err := os.Remove(filepath.Join(suspendSpoolDir(username), name)); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	return map[string]any{"dropped": true}, nil
}

// mailSpoolUnpack takes the kept mail of an account that moved here and delivers it. domains are
// the account's mail domains: a message to any other address has no mailbox any more and is left out.
// Without an archive it only tries again what could not be delivered.
func mailSpoolUnpack(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	if !usernameRE.MatchString(username) || !panelAccount(username) {
		return nil, errors.New("invalid account")
	}
	taken := []string{}
	if str(payload, "archivePath") == "" {
		// The old server has no more: only what could not be delivered before.
		_ = os.Remove(spoolTakenPath(username))
	} else {
		archive, err := migrationArchivePath(str(payload, "archivePath"))
		if err != nil {
			return nil, err
		}
		f, err := os.Open(archive)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		// When the old server could not be told to drop the last batch, it sends it again.
		var before []string
		if raw, err := os.ReadFile(spoolTakenPath(username)); err == nil {
			_ = json.Unmarshal(raw, &before)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
		if taken, err = unpackSpool(f, suspendSpoolDir(username), stringList(payload["domains"]), before); err != nil {
			return nil, err
		}
		// Before anything is delivered: from then on the file in the spool no longer says so.
		raw, _ := json.Marshal(taken)
		if err := os.MkdirAll(filepath.Dir(spoolTakenPath(username)), 0700); err != nil {
			return nil, err
		}
		if err := writeFileAtomic(spoolTakenPath(username), raw, 0600); err != nil {
			return nil, err
		}
	}
	var err error
	left := 0
	if _, suspended := loadSuspendState(username); !suspended { // else the unsuspend delivers it
		if left, err = flushSuspendSpool(username); err != nil {
			return nil, err
		}
	}
	return map[string]any{"taken": len(taken), "left": left}, nil
}

// unpackSpool writes the messages of an archive into dir, without those of before. It returns the
// names of both.
func unpackSpool(archive io.Reader, dir string, domains, before []string) (taken []string, err error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, name := range before {
		known[name] = true
	}
	taken = []string{}
	tr := tar.NewReader(archive)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return taken, nil
		}
		if err != nil {
			return taken, err
		}
		if hdr.Typeflag != tar.TypeReg || !spoolNameRE.MatchString(hdr.Name) || hdr.Size > spoolBatch {
			return taken, fmt.Errorf("unexpected entry %q in the mail archive", hdr.Name)
		}
		if known[hdr.Name] {
			taken = append(taken, hdr.Name)
			continue
		}
		raw, err := io.ReadAll(tr)
		if err != nil {
			return taken, err
		}
		var m spooledMail
		if json.Unmarshal(raw, &m) != nil {
			return taken, fmt.Errorf("message %s is not readable", hdr.Name)
		}
		_, domain, _ := strings.Cut(m.Recipient, "@")
		if !slices.Contains(domains, strings.ToLower(domain)) || !validEnvelopeRecipient(m.Recipient) {
			continue
		}
		if err := writeFileAtomic(filepath.Join(dir, hdr.Name), raw, 0600); err != nil {
			return taken, err
		}
		taken = append(taken, hdr.Name)
	}
}

// mailDKIMExport gives the key of a domain to the panel, which gives it to the domain's new server.
func mailDKIMExport(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	key, err := readNoFollow(filepath.Join("/etc/opendkim/keys", domain, "otono.private"))
	if os.IsNotExist(err) {
		return map[string]any{"key": ""}, nil
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"key": string(key)}, nil
}

// mailDKIMImport stores the key a domain had on its old server and signs with it.
func mailDKIMImport(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	private, record, err := dkimKeyFiles(str(payload, "key"))
	if err != nil {
		return nil, err
	}
	keyDir := filepath.Join("/etc/opendkim/keys", domain)
	if err := os.MkdirAll(keyDir, 0750); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(keyDir, "otono.private"), private, 0600); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(keyDir, "otono.txt"), record, 0600); err != nil {
		return nil, err
	}
	return mailDKIM(map[string]any{"domain": domain}) // the tables, the milter and the owner
}

// dkimKeyFiles checks a private key and gives the two files opendkim-genkey would have made for it.
func dkimKeyFiles(text string) (private, record []byte, err error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		return nil, nil, errors.New("invalid DKIM key")
	}
	var key *rsa.PrivateKey
	if parsed, perr := x509.ParsePKCS8PrivateKey(block.Bytes); perr == nil {
		key, _ = parsed.(*rsa.PrivateKey)
	} else {
		key, _ = x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	if key == nil {
		return nil, nil, errors.New("invalid DKIM key")
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	p := base64.StdEncoding.EncodeToString(public)
	lines := []string{}
	for len(p) > 250 {
		lines, p = append(lines, `"`+p[:250]+`"`), p[250:]
	}
	lines = append(lines, `"`+p+`"`)
	lines[0] = `"p=` + lines[0][1:]
	record = []byte("otono._domainkey\tIN\tTXT\t( \"v=DKIM1; k=rsa; \"\n\t  " + strings.Join(lines, "\n\t  ") + " )\n")
	return pem.EncodeToMemory(block), record, nil
}

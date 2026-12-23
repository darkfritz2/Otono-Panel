package main

// Restore of an uploaded portable archive made by this panel (cpmove-<user>/ with the
// panel's manifest.json, what a backup destination holds). It is unpacked into the
// account's snapshots folder, so the same restore as for a snapshot on this server reads
// it: database users, mailboxes with their passwords, FTP logins and every domain, which
// the cPanel import (migration.go) does not know.

import (
	"archive/tar"
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// otonoSnapshotArchive reports whether the archive of account is this panel's own, and the
// account's main domain (in archives made since the manifest carries it).
func otonoSnapshotArchive(archive, account string) (domain string, ok bool) {
	raw, found := archiveMember(archive, "cpmove-"+account+"/manifest.json", 64<<10, 0)
	if !found {
		return "", false
	}
	named, domain, ok := snapshotManifest(raw)
	return domain, ok && named == account
}

// snapshotManifest reads the manifest.json of this panel's own account backup.
func snapshotManifest(raw string) (account, domain string, ok bool) {
	var m struct {
		Format, Account, Domain string
		Version                 int
	}
	if json.Unmarshal([]byte(raw), &m) != nil || m.Format != "otono-backup" || m.Version != 1 || !usernameRE.MatchString(m.Account) {
		return "", "", false
	}
	return m.Account, domainOrEmpty(m.Domain), true
}

// flatSnapshotArchive recognizes the file that a backup's Archive button makes (backupArchive): the
// same content as otonoSnapshotArchive's, without the folder cpmove-<user>/ at the top.
func flatSnapshotArchive(archive string) (account, domain string, ok bool) {
	// Its first entry is one of the snapshot's own; anything else is not read to the end.
	if first, err := archiveFirstEntry(archive); err != nil || !flatSnapshotFirst[first] {
		return "", "", false
	}
	raw, found := archiveMember(archive, "manifest.json", 64<<10, 0)
	if !found {
		return "", "", false
	}
	return snapshotManifest(raw)
}

// flatSnapshotFirst are the names a snapshot folder can start with ("." when tar packed ".").
var flatSnapshotFirst = map[string]bool{"": true, ".": true, "homedir": true, "homedir.restic": true, "homedir_paths": true, "nobodyfiles": true,
	"mysql": true, "mysql.sql": true, "mysql_host_notes.json": true, "mail": true, "ssl": true, "dns": true, "cron": true, "logs": true,
	"manifest.json": true, "metadata.json": true, "panel.json": true}

// adoptKeep is what a restore reads from an unpacked archive. Everything else goes: a
// homedir.restic would point the restore at a repository, and a zone file can $INCLUDE a
// root file (the records come from the panel and panel.json, which are checked).
var adoptKeep = map[string]bool{"homedir": true, "mysql": true, "mail": true, "ssl": true, "cron": true,
	"mysql.sql": true, "manifest.json": true, "metadata.json": true, "panel.json": true}

const adoptPrefix = "import-"

// backupAdopt (op backup.adopt) unpacks the archive as
// /var/backups/otono/snapshots/<user>/import-<time> and returns the path; the worker
// removes it with backup.prune after the restore. The archive may have been changed since
// the panel made it (the owner can download it), so it is treated as untrusted.
// shortcut: the archive needs its unpacked size free on the root disk; stream it when
// homes outgrow that.
func backupAdopt(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid account")
	}
	archive, err := migrationArchivePath(str(payload, "archivePath"))
	if err != nil {
		return nil, err
	}
	_, foldered := otonoSnapshotArchive(archive, username)
	if !foldered {
		if account, _, ok := flatSnapshotArchive(archive); !ok || account != username {
			return nil, errors.New("not this panel's backup of the account " + username)
		}
	}
	dir := filepath.Join("/var/backups/otono/snapshots", username)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	// Left by a restore that was cut off.
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), adoptPrefix) || strings.HasPrefix(e.Name(), "."+adoptPrefix) {
				_ = os.RemoveAll(filepath.Join(dir, e.Name()))
			}
		}
	}
	staging, err := os.MkdirTemp(dir, "."+adoptPrefix)
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(staging)
	// GNU tar refuses members with ".." and strips a leading "/"; links that leave the
	// folder are made last, so nothing is written through them.
	root := "cpmove-" + username
	into, prefix, only := staging, root+"/", []string{"--", root}
	if !foldered { // the Archive button's: everything goes into a folder of that name
		into, prefix, only = filepath.Join(staging, root), "", nil
		if err := os.Mkdir(into, 0700); err != nil {
			return nil, err
		}
	}
	if err := adoptSizeOK(archive, prefix, staging); err != nil {
		return nil, err
	}
	if out, err := copyOutput(clockOf(payload), copyQuiet, "tar", append([]string{"--no-same-owner", "-xf", archive, "-C", into}, only...)...); err != nil {
		return nil, fmt.Errorf("extract: %s", lastLines(strings.TrimSpace(string(out)), 2))
	}
	// Again on what tar wrote: another spelling of the name (".//panel.json") or a hard link passes adoptSizeOK.
	for _, name := range []string{"mysql.sql", "panel.json"} {
		if info, err := os.Lstat(filepath.Join(staging, root, name)); err == nil && info.Size() > adoptMetaMax {
			return nil, errors.New(name + " in the archive is too large")
		}
	}
	skipped, err := adoptClean(staging, root)
	if err != nil {
		return nil, err
	}
	target := filepath.Join(dir, adoptPrefix+time.Now().UTC().Format("20060102T150405Z"))
	if err := os.Rename(filepath.Join(staging, root), target); err != nil {
		return nil, err
	}
	_ = os.Chmod(target, 0700) // database and mailbox password hashes
	return map[string]any{"path": target, "skipped": skipped}, nil
}

// adoptMetaMax is the most mysql.sql or panel.json may hold: both are read whole.
const adoptMetaMax = 64 << 20

// adoptSizeOK refuses an archive that would not leave 1 GB free where it is unpacked: the
// databases share that disk, and a small archive can unpack to any size.
func adoptSizeOK(archive, prefix, dir string) error {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(dir, &fs); err != nil {
		return err
	}
	free := int64(fs.Bavail)*int64(fs.Bsize) - 1<<30
	r, done, err := openTarStream(archive)
	if err != nil {
		return err
	}
	defer done()
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read archive: %w", err)
		}
		name := strings.TrimPrefix(hdr.Name, "./")
		if hdr.Size > adoptMetaMax && (name == prefix+"mysql.sql" || name == prefix+"panel.json") {
			return fmt.Errorf("%s in the archive is too large", filepath.Base(name))
		}
		if free -= hdr.Size + 4096; free < 0 { // 4096: many empty files fill a disk too
			return errors.New("not enough free disk space to unpack the archive")
		}
	}
}

// rewriteCertPair checks the two files (cleanCertPair) and writes them again from what was read.
func rewriteCertPair(crtPath, keyPath string) error {
	pair, err := tls.LoadX509KeyPair(crtPath, keyPath)
	if err != nil {
		return err
	}
	crt, key, err := cleanCertPair(pair)
	if err != nil {
		return err
	}
	if err := os.WriteFile(crtPath, crt, 0600); err != nil {
		return err
	}
	return os.WriteFile(keyPath, key, 0600)
}

// cleanCertPair checks every certificate of the pair, not only the first, against what OpenSSL
// accepts at the server's security level, and returns both as PEM with nothing else in it:
// "httpd -t" does not load certificates, so one the server refuses, or a broken block after a
// good certificate, passes the test and then stops the web server for every site.
func cleanCertPair(pair tls.Certificate) (crtPEM, keyPEM []byte, err error) {
	var crt bytes.Buffer
	for _, der := range pair.Certificate {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, err
		}
		switch k := c.PublicKey.(type) {
		case *rsa.PublicKey:
			if k.N.BitLen() < 2048 || k.N.BitLen() > 8192 {
				return nil, nil, errors.New("RSA key size")
			}
		case *ecdsa.PublicKey:
			if k.Curve.Params().BitSize < 256 {
				return nil, nil, errors.New("EC key size")
			}
		case ed25519.PublicKey:
		default:
			return nil, nil, errors.New("key type")
		}
		switch c.SignatureAlgorithm {
		case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA, x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512,
			x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS, x509.PureEd25519:
		default:
			// OpenSSL does not look at a root's signature on itself: old roots are SHA-1.
			if !bytes.Equal(c.RawIssuer, c.RawSubject) {
				return nil, nil, errors.New("signature type")
			}
		}
		_ = pem.Encode(&crt, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		return nil, nil, err
	}
	return crt.Bytes(), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), nil
}

// keepLiveCert: the certificate the server has for the domain wins over the backup's.
func keepLiveCert(livePair, backupPair [2]string) bool {
	return betterCert(loadRanked(livePair), loadRanked(backupPair))
}

// How far a browser trusts a certificate.
const (
	rankNone    = iota // none, expired, or its key does not match
	rankSelf           // self-signed
	rankPrivate        // signed by an authority this server does not know
	rankTrusted        // chains to a root this server trusts
)

type rankedCert struct {
	rank     int
	notAfter time.Time
}

// certRoots: the roots a certificate must chain to; nil is the system's. A var for tests.
var certRoots *x509.CertPool

// loadRanked ranks the certificate of a pair whose key matches.
func loadRanked(files [2]string) rankedCert {
	pair, err := tls.LoadX509KeyPair(files[0], files[1])
	if err != nil {
		return rankedCert{}
	}
	return rankCert(pair.Certificate)
}

// rankCert ranks a chain, leaf first. The name is not looked at: the callers check it where it
// matters.
func rankCert(chain [][]byte) rankedCert {
	if len(chain) == 0 {
		return rankedCert{}
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil || time.Now().After(leaf.NotAfter) {
		return rankedCert{}
	}
	ranked := rankedCert{rank: rankPrivate, notAfter: leaf.NotAfter}
	if bytes.Equal(leaf.RawIssuer, leaf.RawSubject) {
		ranked.rank = rankSelf
		return ranked
	}
	inter := x509.NewCertPool()
	for _, der := range chain[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			inter.AddCert(c)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: certRoots, Intermediates: inter}); err == nil {
		ranked.rank = rankTrusted
	}
	return ranked
}

// betterCert: live is an authority's and valid, and old is trusted less or ends sooner. An old
// backup must not bring an expired certificate back, nor one that browsers refuse: a certificate
// from an authority of the account's own making, however long it lasts, does not replace one that
// browsers accept.
func betterCert(live, old rankedCert) bool {
	return live.rank >= rankPrivate && (live.rank > old.rank || live.rank == old.rank && live.notAfter.After(old.notAfter))
}

// adoptClean makes the unpacked tree safe for the snapshot restore, which runs as root and
// trusts the panel's own snapshots.
func adoptClean(staging, root string) ([]string, error) {
	skipped, err := cpmoveEntriesSafe(staging)
	if err != nil {
		return nil, err
	}
	top := filepath.Join(staging, root)
	entries, err := os.ReadDir(top)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !adoptKeep[e.Name()] {
			if err := os.RemoveAll(filepath.Join(top, e.Name())); err != nil {
				return nil, err
			}
		}
	}
	for _, name := range []string{"homedir", "mysql"} { // the restore names both
		if err := os.MkdirAll(filepath.Join(top, name), 0700); err != nil {
			return nil, err
		}
	}
	// A certificate that does not load would stop the web server for every site.
	ssl := filepath.Join(top, "ssl")
	certs, _ := os.ReadDir(ssl)
	for _, e := range certs {
		base := strings.TrimSuffix(strings.TrimSuffix(e.Name(), ".crt"), ".key")
		if base != e.Name() {
			if rewriteCertPair(filepath.Join(ssl, base+".crt"), filepath.Join(ssl, base+".key")) == nil {
				continue
			}
		}
		if err := os.RemoveAll(filepath.Join(ssl, e.Name())); err != nil {
			return nil, err
		}
		skipped = append(skipped, fmt.Sprintf("ssl %q (not a certificate with its key)", e.Name()))
	}
	return skipped, nil
}

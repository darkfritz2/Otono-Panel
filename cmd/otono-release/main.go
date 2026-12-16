// otono-release makes and signs panel update bundles on the release manager's machine.
//
//	otono-release keygen -key release.key            writes a new private key, prints the public key
//	otono-release sign -key release.key -version 3.0.1 -bin DIR -out DIR [-notes TEXT] [-days N]
//	otono-release resign -key release.key -dir DIR [-days N]   new expiry for an existing bundle
//
// sign packs otonod, otono-agent and (when present) otono-mailfilter from -bin into
// otono-<version>-linux-amd64.tar.gz and writes latest.json and latest.json.sig next
// to it. Upload the three files to the panel's update URL. Build every binary with
// -ldflags "-X otonopanel/v3/internal/selfupdate.Version=<version>": a panel that does
// not report the new version after the update is rolled back.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"otonopanel/v3/internal/selfupdate"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "keygen":
		keygen(os.Args[2:])
	case "sign":
		sign(os.Args[2:])
	case "resign":
		resign(os.Args[2:])
	default:
		usage()
	}
}

// usage prints the command forms and exits with code 2.
func usage() {
	fmt.Fprintln(os.Stderr, "usage: otono-release keygen -key FILE | sign -key FILE -version X.Y.Z -bin DIR -out DIR [-notes TEXT] [-days N] | resign -key FILE -dir DIR [-days N]")
	os.Exit(2)
}

// fail prints an error and exits with code 1.
func fail(format string, args ...any) { fmt.Fprintf(os.Stderr, format+"\n", args...); os.Exit(1) }

// keygen writes the private key seed (base64) to a new file with mode 0600 and prints
// the public key. It refuses to overwrite a file.
func keygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	keyPath := fs.String("key", "", "private key file to create")
	_ = fs.Parse(args)
	if *keyPath == "" {
		usage()
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fail("keygen: %v", err)
	}
	f, err := os.OpenFile(*keyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		fail("key file: %v", err)
	}
	_, err = f.WriteString(base64.StdEncoding.EncodeToString(priv.Seed()) + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		fail("key file: %v", err)
	}
	fmt.Println(base64.StdEncoding.EncodeToString(pub))
}

// sign builds the bundle and the signed manifest. It refuses a key that does not match
// the public key in this source tree, and checks its own signature before it writes.
func sign(args []string) {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "private key file")
	version := fs.String("version", "", "release version x.y.z")
	binDir := fs.String("bin", "", "folder with the linux/amd64 binaries")
	outDir := fs.String("out", "", "output folder")
	notes := fs.String("notes", "", "release notes")
	days := fs.Int("days", 30, "days the signed manifest stays valid; publish a fresh one before then")
	_ = fs.Parse(args)
	if *keyPath == "" || *version == "" || *binDir == "" || *outDir == "" {
		usage()
	}
	priv := loadKey(*keyPath)
	if *days < 1 || *days > 366 {
		fail("-days must be 1 to 366")
	}
	now := time.Now().UTC()
	manifest := selfupdate.Manifest{Version: *version, Published: now.Format(time.RFC3339), Expires: now.AddDate(0, 0, *days).Format(time.RFC3339), Notes: *notes,
		Tarball: "otono-" + *version + "-linux-amd64.tar.gz"}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, name := range []string{"otonod", "otono-agent", "otono-mailfilter"} {
		data, err := os.ReadFile(filepath.Join(*binDir, name))
		if os.IsNotExist(err) && name == "otono-mailfilter" {
			continue
		}
		if err != nil {
			fail("%s: %v", name, err)
		}
		if len(data) < 4 || string(data[:4]) != "\x7fELF" {
			fail("%s is not a Linux binary", name)
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0755, Size: int64(len(data)), ModTime: time.Now(), Typeflag: tar.TypeReg}); err != nil {
			fail("tar: %v", err)
		}
		if _, err := tw.Write(data); err != nil {
			fail("tar: %v", err)
		}
		manifest.Files = append(manifest.Files, selfupdate.File{Name: name, SHA256: selfupdate.SHA256Hex(sha256.Sum256(data)), Size: int64(len(data))})
	}
	if err := tw.Close(); err != nil {
		fail("tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		fail("gzip: %v", err)
	}
	manifest.TarballSHA256 = selfupdate.SHA256Hex(sha256.Sum256(buf.Bytes()))
	if err := manifest.Validate(); err != nil {
		fail("manifest: %v", err)
	}
	raw, _ := json.MarshalIndent(manifest, "", "  ")
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw))
	if err := selfupdate.Verify(selfupdate.PublicKey, raw, sig); err != nil {
		fail("self-check: %v", err)
	}
	if err := os.MkdirAll(*outDir, 0755); err != nil {
		fail("out: %v", err)
	}
	for name, data := range map[string][]byte{manifest.Tarball: buf.Bytes(), selfupdate.ManifestName: raw, selfupdate.SignatureName: []byte(sig + "\n")} {
		if err := os.WriteFile(filepath.Join(*outDir, name), data, 0644); err != nil {
			fail("write %s: %v", name, err)
		}
	}
	fmt.Printf("signed %s: %s, %s, %s\n", *version, manifest.Tarball, selfupdate.ManifestName, selfupdate.SignatureName)
}

// loadKey reads a private key file and refuses one that does not match the public key in
// this source tree.
func loadKey(path string) ed25519.PrivateKey {
	seedText, err := os.ReadFile(path)
	if err != nil {
		fail("key: %v", err)
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(seedText)))
	if err != nil || len(seed) != ed25519.SeedSize {
		fail("key file is not a otono-release key")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)) != selfupdate.PublicKey {
		fail("this key does not match the public key built into this source tree")
	}
	return priv
}

// resign gives a published bundle a new expiry without rebuilding it, so the release
// manager can refresh it from cron. Only a manifest whose current signature verifies is
// re-signed; the binaries and their hashes are unchanged.
func resign(args []string) {
	fs := flag.NewFlagSet("resign", flag.ExitOnError)
	keyPath := fs.String("key", "", "private key file")
	dir := fs.String("dir", "", "folder with latest.json and latest.json.sig")
	days := fs.Int("days", 30, "days the signed manifest stays valid")
	_ = fs.Parse(args)
	if *keyPath == "" || *dir == "" {
		usage()
	}
	if *days < 1 || *days > 366 {
		fail("-days must be 1 to 366")
	}
	priv := loadKey(*keyPath)
	manifestPath, sigPath := filepath.Join(*dir, selfupdate.ManifestName), filepath.Join(*dir, selfupdate.SignatureName)
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		fail("manifest: %v", err)
	}
	oldSig, err := os.ReadFile(sigPath)
	if err != nil {
		fail("signature: %v", err)
	}
	if err := selfupdate.Verify(selfupdate.PublicKey, raw, string(oldSig)); err != nil {
		fail("current signature: %v", err)
	}
	var manifest selfupdate.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		fail("manifest: %v", err)
	}
	manifest.Expires = time.Now().UTC().AddDate(0, 0, *days).Format(time.RFC3339)
	if err := manifest.Validate(); err != nil {
		fail("manifest: %v", err)
	}
	raw, _ = json.MarshalIndent(manifest, "", "  ")
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw))
	if err := selfupdate.Verify(selfupdate.PublicKey, raw, sig); err != nil {
		fail("self-check: %v", err)
	}
	// The signature first, then the manifest, each by rename: a panel that reads between
	// the two renames sees a mismatch and tries again at its next check.
	for _, f := range []struct {
		path string
		data []byte
	}{{sigPath, []byte(sig + "\n")}, {manifestPath, raw}} {
		tmp := f.path + ".tmp"
		if err := os.WriteFile(tmp, f.data, 0644); err != nil {
			fail("write: %v", err)
		}
		if err := os.Rename(tmp, f.path); err != nil {
			fail("rename: %v", err)
		}
	}
	fmt.Printf("re-signed %s until %s\n", manifest.Version, manifest.Expires)
}

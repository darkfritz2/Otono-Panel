// Certificates of sites: install, issue, self-signed.

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// certificateInfo returns the issuer name and the expiry of the first certificate in certPEM.
func certificateInfo(certPEM []byte) (string, time.Time, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "", time.Time{}, errors.New("invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", time.Time{}, errors.New("invalid certificate")
	}
	return cert.Issuer.CommonName, cert.NotAfter.UTC(), nil
}

// sslInfo says what certificate a site has on this server. usable: an authority signed it and it has
// not expired, so the panel lists it instead of ordering a new one. trusted: this server knows that
// authority, as browsers do.
func sslInfo(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	path := filepath.Join(siteSSLDir, domain+".crt")
	pair, err := tls.LoadX509KeyPair(path, filepath.Join(siteSSLDir, domain+".key"))
	if errors.Is(err, os.ErrNotExist) {
		return map[string]any{"domain": domain, "usable": false}, nil
	}
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	usable := !bytes.Equal(leaf.RawIssuer, leaf.RawSubject) && time.Now().Before(leaf.NotAfter) && leaf.VerifyHostname(domain) == nil
	return map[string]any{"domain": domain, "usable": usable, "trusted": rankCert(pair.Certificate).rank == rankTrusted, "issuer": leaf.Issuer.CommonName, "notAfter": leaf.NotAfter.UTC().Format(time.RFC3339), "certificatePath": path}, nil
}

// sslFilesMu orders certificate installs, so a self-signed fallback never overwrites a
// certificate installed between its check and its write.
var sslFilesMu sync.Mutex

// siteSSLDir holds the sites' certificates; a var for tests.
var siteSSLDir = "/etc/otono/ssl"

// replaceCertPair puts a checked pair in place of a site's certificate. The caller runs undo
// when the web server does not take it: the old pair, or none, is then back. The caller holds
// sslFilesMu.
func replaceCertPair(domain string, crtPEM, keyPEM []byte) (undo func(), err error) {
	if err := os.MkdirAll(siteSSLDir, 0700); err != nil {
		return nil, err
	}
	files := []struct {
		path string
		mode os.FileMode
		data []byte
		old  []byte
	}{ // the key first: a certificate without its key stops the web server
		{path: filepath.Join(siteSSLDir, domain+".key"), mode: 0600, data: keyPEM},
		{path: filepath.Join(siteSSLDir, domain+".crt"), mode: 0644, data: crtPEM},
	}
	for i := range files {
		// A file that is there and cannot be read must not be taken for "none" by undo.
		if files[i].old, err = os.ReadFile(files[i].path); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	put := func(path string, data []byte, mode os.FileMode) error {
		if err := writeFileAtomic(path, data, mode); err != nil {
			return err
		}
		_ = exec.Command("chcon", "-t", "cert_t", path).Run()
		return nil
	}
	undo = func() {
		for _, f := range files {
			var err error
			if f.old == nil {
				err = os.Remove(f.path)
			} else {
				err = put(f.path, f.old, f.mode)
			}
			if err != nil && !os.IsNotExist(err) {
				log.Printf("certificate of %s: old file not put back: %v", domain, err)
			}
		}
	}
	for _, f := range files {
		if err := put(f.path, f.data, f.mode); err != nil {
			undo()
			return nil, err
		}
	}
	return undo, nil
}

// sslInstall installs a certificate and key for a site and points the web server at them.
func sslInstall(payload map[string]any) (map[string]any, error) {
	sslFilesMu.Lock()
	defer sslFilesMu.Unlock()
	return sslInstallLocked(payload)
}

// sslInstallLocked does the work of sslInstall; the caller holds sslFilesMu.
func sslInstallLocked(payload map[string]any) (_ map[string]any, err error) {
	domain := strings.ToLower(str(payload, "domain"))
	certPEM := str(payload, "certificate")
	keyPEM := str(payload, "privateKey")
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	// A certificate made from a certificate request: its key is on this server (csr.go).
	fromRequest := str(payload, "requestKey") != ""
	if fromRequest {
		path, err := csrKeyPath(str(payload, "requestKey"))
		if err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, errors.New("the private key of this certificate request is no longer on the server")
		}
		keyPEM = string(raw)
	}
	if certPEM == "" || keyPEM == "" || !strings.Contains(certPEM, "BEGIN CERTIFICATE") || !strings.Contains(keyPEM, "PRIVATE KEY") {
		return nil, errors.New("certificate and private key are required")
	}
	issuer, notAfter, err := certificateInfo([]byte(certPEM))
	if err != nil {
		return nil, err
	}
	// Nothing is written until the key matches the certificate and the leaf covers the domain.
	keyPair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, errors.New("certificate and private key do not match")
	}
	if len(keyPair.Certificate) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(keyPair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if err := leaf.VerifyHostname(domain); err != nil {
		return nil, fmt.Errorf("certificate does not cover %s: %w", domain, err)
	}
	if now := time.Now(); fromRequest && (now.Before(leaf.NotBefore) || now.After(leaf.NotAfter)) {
		return nil, errors.New("the certificate is expired or not valid yet")
	}
	crtData, keyData, err := cleanCertPair(keyPair)
	if err != nil {
		return nil, fmt.Errorf("the web server does not accept this certificate: %w", err)
	}
	certPath, keyPath := filepath.Join(siteSSLDir, domain+".crt"), filepath.Join(siteSSLDir, domain+".key")
	undo, err := replaceCertPair(domain, crtData, keyData)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			undo()
		}
	}()

	safe := strings.ReplaceAll(domain, ".", "_")
	if currentStack() == "openlitespeed" {
		if err := olsSiteTLS(domain); err != nil {
			return nil, err
		}
		return map[string]any{"domain": domain, "issuer": issuer, "notAfter": notAfter.Format(time.RFC3339), "certificatePath": certPath}, nil
	}
	if !nginxFront() {
		if err := apacheSiteTLS(domain); err != nil {
			return nil, err
		}
		return map[string]any{"domain": domain, "issuer": issuer, "notAfter": notAfter.Format(time.RFC3339), "certificatePath": certPath}, nil
	}
	configPath := "/etc/nginx/conf.d/otono-" + safe + ".conf"
	original, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("site config: %w", err)
	}
	config := string(original)
	config = regexp.MustCompile(`(?m)^\s*ssl_certificate\s+.*$`).ReplaceAllString(config, "")
	config = regexp.MustCompile(`(?m)^\s*ssl_certificate_key\s+.*$`).ReplaceAllString(config, "")
	config = nginxAddTLSListen(config)
	if !nginxListen443RE.MatchString(config) { // no plain port 80 listen to add it after: never report TLS that is not served
		return nil, errors.New("site config has no listen 80 line to add HTTPS to: apply the site again")
	}
	config = strings.Replace(config, "server {", fmt.Sprintf("server {\n    ssl_certificate %s;\n    ssl_certificate_key %s;", certPath, keyPath), 1)
	if err := writeFileSynced(configPath, []byte(config), 0644); err != nil {
		return nil, err
	}
	if out, err := exec.Command("nginx", "-t").CombinedOutput(); err != nil {
		_ = os.WriteFile(configPath, original, 0644)
		return nil, fmt.Errorf("nginx test: %s", strings.TrimSpace(string(out)))
	}
	if err := reloadNginx(); err != nil {
		_ = os.WriteFile(configPath, original, 0644)
		return nil, fmt.Errorf("nginx reload: %w", err)
	}
	return map[string]any{"domain": domain, "issuer": issuer, "notAfter": notAfter.Format(time.RFC3339), "certificatePath": certPath}, nil
}

// sslIssue gets a certificate from an ACME CA with certbot (http-01 through the document
// root, or dns-01 through a short-lived update key) and installs it.
func sslIssue(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	root := str(payload, "documentRoot")
	email := str(payload, "email")
	if !domainRE.MatchString(domain) || !strings.HasPrefix(root, "/home") || !strings.Contains(email, "@") {
		return nil, errors.New("invalid ACME request")
	}
	staging, _ := payload["staging"].(bool)
	challenge := strings.ToLower(str(payload, "challenge"))
	if challenge == "" {
		challenge = "http-01"
	}
	var args []string
	if challenge == "dns-01" {
		// The zone takes dynamic updates only while certbot runs.
		defer acmeDNSRevoke(domain)
		if _, err := acmeDNSPrepare(map[string]any{"domain": domain}); err != nil {
			return nil, err
		}
		args = []string{"certonly", "--manual", "--preferred-challenges", "dns", "--manual-auth-hook", acmeAuthHook, "--manual-cleanup-hook", acmeCleanupHook, "-d", domain}
	} else {
		var err error
		if args, err = acmeHTTPArgs(domain, root); err != nil {
			return nil, err
		}
	}
	// www.<domain> when the site answers for it and, for http-01, DNS sends it here. mail.<domain> on
	// the same certificate, so mail apps asking for it get it (mail_tls.go).
	extra := []string{}
	if www := siteWWW(payload, domain); www != "" && (challenge == "dns-01" || resolvesHere(www)) {
		extra = append(extra, www)
	}
	if challenge != "dns-01" {
		if name := mailACMEName(domain); name != "" {
			extra = append(extra, name)
		}
	}
	// --cert-name keeps /etc/letsencrypt/live/<domain> when the names change; --expand adds a name to an older one.
	tail := []string{"--cert-name", domain, "--expand", "--non-interactive", "--agree-tos", "-m", email}
	ca, removeEAB, err := acmeServerArgsFor(payload, staging, domain)
	if err != nil {
		return nil, err
	}
	defer removeEAB()
	// A certificate authority chosen for this certificate replaces a valid one of another: certbot
	// would keep that until it is due.
	chosen, _ := payload["authorityChosen"].(bool)
	renewal, renewalErr := os.ReadFile("/etc/letsencrypt/renewal/" + domain + ".conf")
	newCA := chosen && renewalErr == nil && !sameACMEServer(string(renewal), str(payload, "server"))
	if newCA {
		tail = append(tail, "--force-renewal")
	} else {
		tail = append(tail, "--keep-until-expiring")
	}
	// A certificate not yet due that already has every name stays: a name set that differs from
	// the lineage's (an extra name not checkable this time, dns-01) would otherwise reissue and drop it.
	live := "/etc/letsencrypt/live/" + domain + "/"
	if pair, err := tls.LoadX509KeyPair(live+"fullchain.pem", live+"privkey.pem"); err == nil && !newCA {
		if leaf, err := x509.ParseCertificate(pair.Certificate[0]); err == nil && time.Until(leaf.NotAfter) > 30*24*time.Hour &&
			leaf.VerifyHostname(domain) == nil && !slices.ContainsFunc(extra, func(name string) bool { return leaf.VerifyHostname(name) != nil }) {
			certPEM, _ := os.ReadFile(live + "fullchain.pem")
			keyPEM, _ := os.ReadFile(live + "privkey.pem")
			return sslInstall(map[string]any{"domain": domain, "certificate": string(certPEM), "privateKey": string(keyPEM)})
		}
	}
	certbot := func() ([]byte, error) {
		all := slices.Clone(args)
		for _, name := range extra {
			all = append(all, "-d", name)
		}
		return exec.Command("certbot", append(append(all, tail...), ca...)...).CombinedOutput()
	}
	note := ""
	out, err := certbot()
	for err != nil {
		// The site must not lose its certificate over an extra name.
		left, dropped := certNamesLeft(extra, string(out))
		if len(dropped) == 0 {
			break
		}
		note = strings.TrimPrefix(note+"; "+strings.Join(dropped, ", ")+" left out: its check failed ("+lastLines(string(out), 1)+")", "; ")
		log.Printf("ssl %s: %s", domain, note)
		extra = left
		out, err = certbot()
	}
	if err != nil {
		return nil, fmt.Errorf("certbot: %s", strings.TrimSpace(string(out)))
	}
	if note != "" {
		res, err := sslIssueInstall(domain)
		if res != nil {
			res["note"] = note
		}
		return res, err
	}
	return sslIssueInstall(domain)
}

// sslSelfSigned gives a site without a certificate a self-signed one (Tweak settings), so HTTPS
// answers until AutoSSL or an import replaces the files. A site that has any certificate is left alone.
func sslSelfSigned(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	sslFilesMu.Lock()
	defer sslFilesMu.Unlock()
	if fileExists("/etc/otono/ssl/" + domain + ".crt") {
		return map[string]any{"domain": domain, "skipped": true}, nil
	}
	certPEM, keyPEM, err := selfSignedPEM([]string{domain, "www." + domain}, 1)
	if err != nil {
		return nil, err
	}
	return sslInstallLocked(map[string]any{"domain": domain, "certificate": string(certPEM), "privateKey": string(keyPEM)})
}

// selfSignedPEM makes a self-signed P-256 certificate for names (the first is the CN), valid for years.
func selfSignedPEM(names []string, years int) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, nil, err
	}
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(years, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

// sslIssueInstall installs the certificate certbot keeps under /etc/letsencrypt/live/<domain>.
func sslIssueInstall(domain string) (map[string]any, error) {
	certPEM, err := os.ReadFile("/etc/letsencrypt/live/" + domain + "/fullchain.pem")
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile("/etc/letsencrypt/live/" + domain + "/privkey.pem")
	if err != nil {
		return nil, err
	}
	return sslInstall(map[string]any{"domain": domain, "certificate": string(certPEM), "privateKey": string(keyPEM)})
}

// acmeServerArgs is the CA part of a certbot command. A custom CA replaces Let's Encrypt;
// certbot rejects --staging together with --server.
// acmeServerArgsFor adds the key type (Tweak settings) for a certificate lineage that does not
// exist yet; an existing one keeps its type, which certbot would not change without asking.
// The returned function removes the file with the CA's account binding: call it after certbot.
func acmeServerArgsFor(payload map[string]any, staging bool, certName string) ([]string, func(), error) {
	var keyArgs []string
	if kt := str(payload, "keyType"); (kt == "ecdsa" || kt == "rsa") && certName != "" && !fileExists("/etc/letsencrypt/renewal/"+certName+".conf") {
		keyArgs = []string{"--key-type", kt}
		if kt == "rsa" {
			keyArgs = append(keyArgs, "--rsa-key-size", "2048")
		}
	}
	server := str(payload, "server")
	if server == "" {
		if staging || os.Getenv("OTONO_ACME_STAGING") == "1" {
			return append(keyArgs, "--staging"), func() {}, nil
		}
		return keyArgs, func() {}, nil
	}
	// Checked again at every use: the name may point elsewhere than when it was saved.
	if err := checkACMEDirectory(server); err != nil {
		return nil, nil, fmt.Errorf("the certificate authority %s cannot be used: %w", server, err)
	}
	eab, remove, err := eabConfig(str(payload, "eabKid"), str(payload, "eabHmac"))
	if err != nil {
		return nil, nil, fmt.Errorf("the certificate authority %s cannot be used: %w", server, err)
	}
	return append(append(keyArgs, "--server", server), eab...), remove, nil
}

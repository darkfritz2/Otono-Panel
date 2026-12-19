// Certificate requests: the private key and the request (CSR) for a certificate bought elsewhere.

package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// csrKeyDir holds the keys of requests, next to the installed ones but not among them: panelCerts
// reads /etc/otono/ssl/*. The key is made here and never sent to the panel, so it is not in the
// database, a job or a log.
const csrKeyDir = "/etc/otono/ssl/requests"

const maxCSRNames = 20

// csrKeyRE is a key's name: the request's domain and a random part. A domain has no "_".
var csrKeyRE = regexp.MustCompile(`^([a-z0-9.-]+)_[0-9a-f]{32}$`)

// csrMu lets one key be made at a time: an RSA 4096 key keeps a CPU busy for seconds.
var csrMu sync.Mutex

func csrKeyPath(name string) (string, error) {
	m := csrKeyRE.FindStringSubmatch(name)
	if m == nil || !domainRE.MatchString(m[1]) {
		return "", errors.New("invalid key name")
	}
	return filepath.Join(csrKeyDir, name+".key"), nil
}

// csrCreate makes a key and the request for it, and stores the key. Payload: domain, names (the
// domain is added when it is not there), keyType, organization, locality, state, country.
func csrCreate(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	list, _ := payload["names"].([]any)
	names := []string{domain}
	for _, item := range list {
		if name, _ := item.(string); name != domain {
			names = append(names, name)
		}
	}
	subject := map[string]string{}
	for _, field := range []string{"organization", "locality", "state", "country"} {
		subject[field] = str(payload, field)
	}
	csrMu.Lock()
	defer csrMu.Unlock()
	keyPEM, csrPEM, err := makeCSR(names, str(payload, "keyType"), subject)
	if err != nil {
		return nil, err
	}
	random := make([]byte, 16)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}
	name := domain + "_" + hex.EncodeToString(random)
	path, err := csrKeyPath(name)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(csrKeyDir, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	_, err = f.Write(keyPEM)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	_ = exec.Command("chcon", "-t", "cert_t", path).Run()
	return map[string]any{"key": name, "csr": string(csrPEM)}, nil
}

// makeCSR makes a key of keyType and a request for names (the first is the common name).
func makeCSR(names []string, keyType string, subject map[string]string) (keyPEM, csrPEM []byte, err error) {
	if len(names) == 0 || len(names) > maxCSRNames {
		return nil, nil, fmt.Errorf("a request needs 1 to %d names", maxCSRNames)
	}
	for i, name := range names {
		if base, wildcard := strings.CutPrefix(name, "*."); len(name) > 253 || !domainRE.MatchString(base) || wildcard && i == 0 {
			return nil, nil, fmt.Errorf("invalid name %q", name)
		}
	}
	for field, value := range subject {
		if utf8.RuneCountInString(value) > 64 || !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl) {
			return nil, nil, errors.New("invalid " + field)
		}
	}
	if c := subject["country"]; c != "" && !regexp.MustCompile(`^[A-Z]{2}$`).MatchString(c) {
		return nil, nil, errors.New("the country must be a two-letter code")
	}
	one := func(value string) []string {
		if value == "" {
			return nil
		}
		return []string{value}
	}
	request := x509.CertificateRequest{DNSNames: names, Subject: pkix.Name{Organization: one(subject["organization"]),
		Locality: one(subject["locality"]), Province: one(subject["state"]), Country: one(subject["country"])}}
	if len(names[0]) <= 64 { // the limit of a common name; the names count, not this field
		request.Subject.CommonName = names[0]
	}
	var key crypto.Signer
	switch keyType {
	case "rsa2048":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case "rsa4096":
		key, err = rsa.GenerateKey(rand.Reader, 4096)
	case "ecdsa":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		return nil, nil, errors.New("invalid key type")
	}
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &request, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// csrDelete removes a request's key.
func csrDelete(payload map[string]any) (map[string]any, error) {
	path, err := csrKeyPath(str(payload, "key"))
	if err != nil {
		return nil, err
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return map[string]any{"deleted": true}, nil
}

// removeCSRKeys removes the keys of a site's requests with the site.
func removeCSRKeys(domain string) {
	keys, _ := filepath.Glob(filepath.Join(csrKeyDir, domain+"_*.key"))
	for _, key := range keys {
		_ = os.Remove(key)
	}
}

package api

// TLS for the administrator (2087) and account (2083) panels. Both ports speak
// HTTPS from the first start: without a certificate of its own the panel makes a self-signed
// one, so a password never crosses the network in clear text.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// selfSignedPair returns cert.pem and key.pem in dir, creating a 10-year self-signed
// ECDSA certificate for this host when they are missing.
func selfSignedPair(dir, commonName string) (string, string, error) {
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if info, err := os.Stat(certPath); err == nil && info.Size() > 0 { // empty after a power cut: made again
		return certPath, keyPath, nil
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", "", err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: commonName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if host, err := os.Hostname(); err == nil {
		tpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", err
	}
	// Key first: a cert.pem without its key would stop the next start from making a new pair.
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}

// panelTLSDir holds the panel's own certificate (owned by the otono user).
func panelTLSDir() string {
	if d := strings.TrimSpace(os.Getenv("OTONO_TLS_DIR")); d != "" {
		return d
	}
	return "/opt/otono-v3/panel-tls"
}

// PanelTLS is the TLS config for the panel ports. certPath and keyPath name a certificate
// the administrator installed (OTONO_TLS_CERT, OTONO_TLS_KEY); empty means the self-signed
// pair in panelTLSDir. The files are read again when they change, so a renewed or
// replaced certificate needs no restart.
//
// Without an installed certificate the panel prefers the server hostname's certificate,
// which the agent copies to /etc/otono/panel-tls when Let's Encrypt issues or renews it
// (Email › Mail server settings › Mail TLS), so https://<hostname>:2087 is trusted; the
// self-signed pair answers until then, and for any other name (such as the bare IP).
func PanelTLS(certPath, keyPath string) (*tls.Config, error) {
	if certPath != "" && keyPath != "" {
		r := &certReloader{certPath: certPath, keyPath: keyPath}
		if _, err := r.load(); err != nil {
			return nil, err
		}
		panelCertFor = func(string) (*tls.Certificate, error) { return r.load() }
		return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return r.load() }}, nil
	}
	selfCert, selfKey, err := selfSignedPair(panelTLSDir(), "Otono Panel")
	if err != nil {
		return nil, err
	}
	self := &certReloader{certPath: selfCert, keyPath: selfKey}
	if _, err := self.load(); err != nil {
		return nil, err
	}
	host := &certReloader{certPath: hostCertDir + "/hostname.crt", keyPath: hostCertDir + "/hostname.key"}
	// The same choice by name alone, for the pin in a join command (node_join.go).
	panelCertFor = func(name string) (*tls.Certificate, error) {
		if pair, err := host.load(); err == nil && name != "" && pair.Leaf != nil && pair.Leaf.VerifyHostname(name) == nil {
			return pair, nil
		}
		return self.load()
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		// Only for the name it was issued for: a client by IP (no server name) gets the
		// self-signed pair, as SupportsCertificate does not look at names.
		if pair, err := host.load(); err == nil && hello.ServerName != "" && pair.Leaf != nil &&
			pair.Leaf.VerifyHostname(hello.ServerName) == nil && hello.SupportsCertificate(pair) == nil {
			return pair, nil
		}
		return self.load()
	}}, nil
}

// hostCertDir is where the agent puts the hostname certificate for the panel.
const hostCertDir = "/etc/otono/panel-tls"

// certReloader keeps the loaded pair and loads it again when either file's mtime changes.
type certReloader struct {
	mu                sync.Mutex
	certPath, keyPath string
	mod               time.Time
	pair              *tls.Certificate
}

func (c *certReloader) load() (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ci, err1 := os.Stat(c.certPath)
	ki, err2 := os.Stat(c.keyPath)
	if err1 != nil || err2 != nil {
		if c.pair != nil {
			return c.pair, nil // a file being replaced: keep serving the last good pair
		}
		if err1 != nil {
			return nil, err1
		}
		return nil, err2
	}
	mod := ci.ModTime()
	if ki.ModTime().After(mod) {
		mod = ki.ModTime()
	}
	if c.pair != nil && mod.Equal(c.mod) {
		return c.pair, nil
	}
	pair, err := tls.LoadX509KeyPair(c.certPath, c.keyPath)
	if err != nil {
		if c.pair != nil {
			return c.pair, nil // cert and key written one after the other: wait for both
		}
		return nil, err
	}
	c.pair, c.mod = &pair, mod
	return c.pair, nil
}

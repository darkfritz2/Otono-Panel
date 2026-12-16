package main

// Node enrollment: a private CA with a server certificate for the agent's TLS listener
// and a client certificate for otonod.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var nodeNameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)

// nodeEnroll creates the CA and both certificates under /etc/otono/nodes/<name> and returns them.
func nodeEnroll(payload map[string]any) (map[string]any, error) {
	name := strings.ToLower(strings.TrimSpace(str(payload, "name")))
	hostname := strings.TrimSpace(str(payload, "hostname"))
	if !nodeNameRE.MatchString(name) {
		return nil, errors.New("invalid node name")
	}
	if hostname == "" {
		hostname = name
	}
	dir := filepath.Join("/etc/otono/nodes", name)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, err
	}
	caKey, caCert, caPEM, err := makeCA("Otono " + name + " CA")
	if err != nil {
		return nil, err
	}
	serverCert, serverKeyPEM, serverCertPEM, serverFP, serverExpiry, err := makeLeaf(caCert, caKey, "otono-agent-"+name, []string{hostname, "localhost"}, []string{"127.0.0.1"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	if err != nil {
		return nil, err
	}
	_, clientKeyPEM, clientCertPEM, _, _, err := makeLeaf(caCert, caKey, "otonod-"+name, nil, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err != nil {
		return nil, err
	}
	_ = serverCert
	files := map[string][]byte{
		"ca.crt": caPEM, "ca.key": pemBlock("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(caKey)),
		"server.crt": serverCertPEM, "server.key": serverKeyPEM,
		"client.crt": clientCertPEM, "client.key": clientKeyPEM,
	}
	for file, data := range files {
		mode := os.FileMode(0644)
		if strings.HasSuffix(file, ".key") {
			mode = 0600
		}
		if err := os.WriteFile(filepath.Join(dir, file), data, mode); err != nil {
			return nil, err
		}
	}
	return map[string]any{
		"name": name, "hostname": hostname, "dir": dir,
		"caCert": string(caPEM), "serverCert": string(serverCertPEM), "serverKey": string(serverKeyPEM),
		"clientCert": string(clientCertPEM), "clientKey": string(clientKeyPEM),
		"fingerprint": serverFP, "expiresAt": serverExpiry.UTC().Format(time.RFC3339),
	}, nil
}

// makeCA creates a self-signed RSA 3072 CA valid for ten years.
func makeCA(cn string) (*rsa.PrivateKey, *x509.Certificate, []byte, error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	return key, cert, pemBlock("CERTIFICATE", der), nil
}

// makeLeaf issues an RSA 3072 certificate valid for two years. It returns the
// certificate, key PEM, certificate PEM, SHA-256 fingerprint and expiry.
func makeLeaf(ca *x509.Certificate, caKey *rsa.PrivateKey, cn string, dns []string, ips []string, usage []x509.ExtKeyUsage) (*x509.Certificate, []byte, []byte, string, time.Time, error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, nil, nil, "", time.Time{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(2, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: usage, DNSNames: dns,
	}
	for _, raw := range ips {
		if ip := parseIP(raw); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, "", time.Time{}, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, "", time.Time{}, err
	}
	fp := sha256.Sum256(der)
	return cert, pemBlock("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key)), pemBlock("CERTIFICATE", der), "sha256:" + hex.EncodeToString(fp[:]), cert.NotAfter, nil
}

func parseIP(raw string) net.IP {
	// Keep this local to avoid changing the agent's networking imports.
	return net.ParseIP(raw)
}

// pemBlock PEM-encodes DER bytes.
func pemBlock(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

var _ = fmt.Sprint
var _ = errors.New

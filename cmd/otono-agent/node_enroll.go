package main

// Node enrollment: a private CA with a server certificate for the agent's TLS listener
// and a client certificate for otonod.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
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

// nodesDir holds one folder per remote node: its CA and otonod's client certificate.
var nodesDir = "/etc/otono/nodes"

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
	dir := filepath.Join(nodesDir, name)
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
		if err := writeFileSynced(filepath.Join(dir, file), data, mode); err != nil {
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

// nodeHostRE is a host name as it may stand in a certificate: no wildcard, no spaces.
var nodeHostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// nodeSign gives a joining server its certificate without ever seeing its private key: the
// server sends a certificate request, and only the public key of that request is used. The
// names and addresses in the certificate come from the panel (payload dns and ips), never
// from the request, so a server cannot ask for a certificate in another server's name.
// The CA and otonod's client certificate are made here and kept under /etc/otono/nodes/<name>.
// renew: the CA stays, because the server trusts it already; only the two certificates are new.
func nodeSign(payload map[string]any) (map[string]any, error) {
	name := strings.ToLower(strings.TrimSpace(str(payload, "name")))
	if !nodeNameRE.MatchString(name) {
		return nil, errors.New("invalid node name")
	}
	var dns, ips []string
	for _, v := range anyList(payload["dns"]) {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(v), "."))
		if len(host) > 253 || !nodeHostRE.MatchString(host) {
			return nil, errors.New("invalid host name for the certificate")
		}
		dns = append(dns, host)
	}
	for _, v := range anyList(payload["ips"]) {
		if net.ParseIP(v) == nil {
			return nil, errors.New("invalid address for the certificate")
		}
		ips = append(ips, v)
	}
	if len(dns)+len(ips) == 0 {
		return nil, errors.New("the certificate needs a host name or an address")
	}
	block, _ := pem.Decode([]byte(str(payload, "csr")))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("not a certificate request")
	}
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, errors.New("certificate request: " + err.Error())
	}
	// The signature shows that the sender holds the private key of the request.
	if err := request.CheckSignature(); err != nil {
		return nil, errors.New("certificate request: wrong signature")
	}
	switch key := request.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if key.Curve != elliptic.P256() && key.Curve != elliptic.P384() {
			return nil, errors.New("certificate request: use a P-256 or P-384 key")
		}
	case *rsa.PublicKey:
		if key.N.BitLen() < 3072 {
			return nil, errors.New("certificate request: an RSA key needs 3072 bits")
		}
	default:
		return nil, errors.New("certificate request: unsupported key type")
	}
	dir := filepath.Join(nodesDir, name)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, err
	}
	renew, _ := payload["renew"].(bool)
	readCA := func() (*rsa.PrivateKey, *x509.Certificate, []byte, error) { return makeCA("Otono " + name + " CA") }
	if renew {
		readCA = func() (*rsa.PrivateKey, *x509.Certificate, []byte, error) { return loadCA(dir) }
	}
	caKey, caCert, caPEM, err := readCA()
	if err != nil {
		return nil, err
	}
	serverCertPEM, serverFP, serverExpiry, err := signLeaf(caCert, caKey, request.PublicKey, "otono-agent-"+name, dns, ips, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	if err != nil {
		return nil, err
	}
	_, clientKeyPEM, clientCertPEM, _, _, err := makeLeaf(caCert, caKey, "otonod-"+name, nil, nil, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{"server.crt": serverCertPEM, "client.crt": clientCertPEM, "client.key": clientKeyPEM}
	if !renew {
		files["ca.crt"], files["ca.key"] = caPEM, pemBlock("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(caKey))
	}
	for file, data := range files {
		mode := os.FileMode(0644)
		if strings.HasSuffix(file, ".key") {
			mode = 0600
		}
		if err := writeFileAtomic(filepath.Join(dir, file), data, mode); err != nil {
			return nil, err
		}
	}
	if !renew { // an earlier manual enrollment left the server's key here; this node keeps its own
		_ = os.Remove(filepath.Join(dir, "server.key"))
	}
	return map[string]any{
		"name": name, "caCert": string(caPEM), "serverCert": string(serverCertPEM),
		"clientCert": string(clientCertPEM), "clientKey": string(clientKeyPEM),
		"fingerprint": serverFP, "expiresAt": serverExpiry.UTC().Format(time.RFC3339),
	}, nil
}

// loadCA reads the CA that made a server's certificates.
func loadCA(dir string) (*rsa.PrivateKey, *x509.Certificate, []byte, error) {
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key"))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("the authority that made this server's certificate cannot be read (%s): %w", dir, err)
	}
	key, ok := pair.PrivateKey.(*rsa.PrivateKey)
	if !ok || !pair.Leaf.IsCA || time.Now().AddDate(2, 0, 0).After(pair.Leaf.NotAfter) {
		return nil, nil, nil, errors.New("the authority that made this server's certificate cannot sign for two more years")
	}
	return key, pair.Leaf, pemBlock("CERTIFICATE", pair.Certificate[0]), nil
}

// nodeForget removes what this agent keeps for a server that left the panel: with its CA key
// gone nobody can sign a certificate that machine would still trust.
func nodeForget(payload map[string]any) (map[string]any, error) {
	name := strings.ToLower(strings.TrimSpace(str(payload, "name")))
	if !nodeNameRE.MatchString(name) {
		return nil, errors.New("invalid node name")
	}
	return map[string]any{"name": name}, os.RemoveAll(filepath.Join(nodesDir, name))
}

// anyList reads a JSON array of strings from a payload value.
func anyList(v any) []string {
	raw, _ := v.([]any)
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

// makeLeaf issues an RSA 3072 certificate valid for two years. It returns the
// certificate, key PEM, certificate PEM, SHA-256 fingerprint and expiry.
func makeLeaf(ca *x509.Certificate, caKey *rsa.PrivateKey, cn string, dns []string, ips []string, usage []x509.ExtKeyUsage) (*x509.Certificate, []byte, []byte, string, time.Time, error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, nil, nil, "", time.Time{}, err
	}
	certPEM, fp, expiry, err := signLeaf(ca, caKey, &key.PublicKey, cn, dns, ips, usage)
	if err != nil {
		return nil, nil, nil, "", time.Time{}, err
	}
	block, _ := pem.Decode(certPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, nil, "", time.Time{}, err
	}
	return cert, pemBlock("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key)), certPEM, fp, expiry, nil
}

// signLeaf issues a certificate for a public key, valid for two years. It returns the
// certificate PEM, its SHA-256 fingerprint and its expiry.
func signLeaf(ca *x509.Certificate, caKey *rsa.PrivateKey, pub any, cn string, dns []string, ips []string, usage []x509.ExtKeyUsage) ([]byte, string, time.Time, error) {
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
	der, err := x509.CreateCertificate(rand.Reader, template, ca, pub, caKey)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	fp := sha256.Sum256(der)
	return pemBlock("CERTIFICATE", der), "sha256:" + hex.EncodeToString(fp[:]), template.NotAfter, nil
}

func parseIP(raw string) net.IP {
	// Keep this local to avoid changing the agent's networking imports.
	return net.ParseIP(raw)
}

// pemBlock PEM-encodes DER bytes.
func pemBlock(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

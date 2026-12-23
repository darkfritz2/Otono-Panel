package main

// The agent's optional TLS listener for a control plane on another machine. Clients must
// present a certificate signed by the node CA (mutual TLS, TLS 1.3 only).

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Until a client has shown its certificate it may be anyone: it gets agentTLSHandshake to do
// so, and only so many connections may be in that state at once, in total and per address (an
// IPv6 /64 counts as one). The total only keeps file descriptors free: were it low, a few
// addresses could fill it and keep the control plane out.
// Afterwards it is the control plane, whose long operations hold their connection for hours.
const (
	agentTLSHandshake  = 10 * time.Second
	agentTLSWaiting    = 4096
	agentTLSWaitingPer = 16
)

// startAgentTLS serves agent requests on OTONO_AGENT_TLS_ADDR (default 0.0.0.0:7443).
// Without a certificate, key and CA it logs why and returns.
func startAgentTLS() {
	addr := os.Getenv("OTONO_AGENT_TLS_ADDR")
	if addr == "" {
		addr = "0.0.0.0:7443"
	}
	certPath, keyPath, caPath := agentTLSFiles()
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		log.Printf("agent TLS disabled: %v", err)
		return
	}
	caRaw, err := os.ReadFile(caPath)
	if err != nil {
		log.Printf("agent TLS disabled: %v", err)
		return
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caRaw) {
		log.Printf("agent TLS disabled: invalid CA")
		return
	}
	agentCert.Store(&cert)
	config := &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return agentCert.Load(), nil }, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("agent TLS listen: %v", err)
		return
	}
	log.Printf("otono-agent TLS listening on %s", addr)
	serveAgentTLS(listener, config, agentTLSHandshake, handle)
}

// agentCert is the certificate the listener shows; a renewal (nodeCert) replaces it while it runs.
var agentCert atomic.Pointer[tls.Certificate]

// agentTLSFiles are the paths of this server's certificate, its key and the CA it trusts.
func agentTLSFiles() (cert, key, ca string) {
	path := func(env, file string) string {
		if value := os.Getenv(env); value != "" {
			return value
		}
		return "/etc/otono/agent-tls/" + file
	}
	return path("OTONO_AGENT_TLS_CERT", "server.crt"), path("OTONO_AGENT_TLS_KEY", "server.key"), path("OTONO_AGENT_TLS_CA", "ca.crt")
}

// nodeCSR is the op node.csr: a certificate request for the key this server has. The key stays:
// then a renewal replaces one file, and a crash cannot leave a certificate without its key.
func nodeCSR() (map[string]any, error) {
	certPath, keyPath, _ := agentTLSFiles()
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, errors.New("this server's certificate cannot be read: " + err.Error())
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "otono-agent"}}, pair.PrivateKey)
	if err != nil {
		return nil, err
	}
	// The one it shows now, which is not always the one on disk: the panel must go on accepting it.
	shown := pair.Certificate[0]
	if serving := agentCert.Load(); serving != nil {
		shown = serving.Certificate[0]
	}
	return map[string]any{"csr": string(pemBlock("CERTIFICATE REQUEST", der)), "fingerprint": fmt.Sprintf("sha256:%x", sha256.Sum256(shown))}, nil
}

// nodeCert is the op node.cert {cert}: takes the renewed certificate, when it fits this server's key
// and comes from the CA it trusts already. New connections see it at once.
func nodeCert(payload map[string]any) (map[string]any, error) {
	certPath, keyPath, caPath := agentTLSFiles()
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	caRaw, err := os.ReadFile(caPath)
	if err != nil {
		return nil, err
	}
	raw := []byte(str(payload, "cert") + "\n")
	pair, err := tls.X509KeyPair(raw, key)
	if err != nil {
		return nil, errors.New("the certificate is not for this server's key: " + err.Error())
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caRaw)
	if _, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return nil, errors.New("the certificate is not from this server's panel: " + err.Error())
	}
	if err := writeFileAtomic(certPath, raw, 0644); err != nil {
		return nil, err
	}
	agentCert.Store(&pair)
	return map[string]any{"expiresAt": pair.Leaf.NotAfter.UTC().Format(time.RFC3339)}, nil
}

// tlsClientKey is the address a connection counts for: an IPv6 customer has a whole /64.
func tlsClientKey(remote string) string {
	addr, err := netip.ParseAddrPort(remote)
	if err != nil {
		return remote
	}
	ip := addr.Addr().Unmap()
	if ip.Is6() {
		if prefix, err := ip.WithZone("").Prefix(64); err == nil {
			return prefix.String()
		}
	}
	return ip.String()
}

// serveAgentTLS accepts connections until the listener is closed and passes each one whose
// handshake succeeded to serve.
func serveAgentTLS(listener net.Listener, config *tls.Config, handshake time.Duration, serve func(net.Conn)) {
	var mu sync.Mutex
	total, waiting := 0, map[string]int{}
	for {
		conn, err := listener.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(100 * time.Millisecond) // out of file descriptors: do not spin
			continue
		}
		from := tlsClientKey(conn.RemoteAddr().String())
		mu.Lock()
		full := total >= agentTLSWaiting || waiting[from] >= agentTLSWaitingPer
		if !full {
			total++
			waiting[from]++
		}
		mu.Unlock()
		if full {
			conn.Close()
			continue
		}
		go func() {
			secure := tls.Server(conn, config)
			_ = conn.SetDeadline(time.Now().Add(handshake))
			err := secure.Handshake()
			mu.Lock()
			total--
			if waiting[from]--; waiting[from] == 0 {
				delete(waiting, from)
			}
			mu.Unlock()
			if err != nil {
				conn.Close()
				return
			}
			_ = conn.SetDeadline(time.Time{}) // serve sets its own
			serve(secure)
		}()
	}
}

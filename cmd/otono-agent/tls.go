package main

// The agent's optional TLS listener for a control plane on another machine. Clients must
// present a certificate signed by the node CA (mutual TLS, TLS 1.3 only).

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"net"
	"net/netip"
	"os"
	"sync"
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
	certPath := os.Getenv("OTONO_AGENT_TLS_CERT")
	keyPath := os.Getenv("OTONO_AGENT_TLS_KEY")
	caPath := os.Getenv("OTONO_AGENT_TLS_CA")
	if certPath == "" {
		certPath = "/etc/otono/agent-tls/server.crt"
	}
	if keyPath == "" {
		keyPath = "/etc/otono/agent-tls/server.key"
	}
	if caPath == "" {
		caPath = "/etc/otono/agent-tls/ca.crt"
	}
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
	config := &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("agent TLS listen: %v", err)
		return
	}
	log.Printf("otono-agent TLS listening on %s", addr)
	serveAgentTLS(listener, config, agentTLSHandshake, handle)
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

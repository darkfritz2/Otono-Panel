package main

// The agent's optional TLS listener for a control plane on another machine. Clients must
// present a certificate signed by the node CA (mutual TLS, TLS 1.3 only).

import (
	"crypto/tls"
	"crypto/x509"
	"log"
	"os"
	"time"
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
	listener, err := tls.Listen("tcp", addr, config)
	if err != nil {
		log.Printf("agent TLS listen: %v", err)
		return
	}
	log.Printf("otono-agent TLS listening on %s", addr)
	for {
		conn, err := listener.Accept()
		if err != nil {
			time.Sleep(100 * time.Millisecond) // out of file descriptors: do not spin
			continue
		}
		go handle(conn)
	}
}

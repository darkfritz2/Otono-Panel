package main

import (
	"net"
	"testing"
	"time"
)

// The kernel reports uid 0 for a socket its owner has closed: that must not pass as root.
func TestTCPPeerUIDClosedSocket(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, ok := tcpPeerUID(conn); !ok {
		t.Error("an open socket's owner was not found")
	}
	client.Close()
	time.Sleep(50 * time.Millisecond)
	if uid, ok := tcpPeerUID(conn); ok {
		t.Errorf("a closed socket passed as uid %d", uid)
	}
}

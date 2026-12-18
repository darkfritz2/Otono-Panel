package main

import (
	"net"
	"syscall"
	"testing"
)

func TestAdoptListeners(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f, err := l.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	fd, err := syscall.Dup(int(f.Fd())) // adoptListeners closes the descriptor it is given
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	l.Close()
	got := adoptListeners(fd, 1)[addr]
	if got == nil {
		t.Fatalf("no listener for %s", addr)
	}
	defer got.Close()
	go func() {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
		}
	}()
	c, err := got.Accept()
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

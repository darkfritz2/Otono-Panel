package main

import "testing"

func TestServerOwner(t *testing.T) {
	head := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	srv, cli := "0100007F:2720", "0100007F:9C40"
	listenRoot := "   0: " + srv + " 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n"
	listenUser := "   0: " + srv + " 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1001        0 1\n"
	queued := "   1: " + srv + " " + cli + " 01 00000000:00000000 00:00000000 00000000     0        0 0\n"
	if uid, ok := serverOwner(head+listenRoot+queued, srv, cli); !ok || uid != 0 {
		t.Fatal("root listener passes")
	}
	// A user listening without accept(): the queued connection shows uid 0, the listener 1001.
	if uid, ok := serverOwner(head+listenUser+queued, srv, cli); !ok || uid != 1001 {
		t.Fatalf("user listener must not pass as root: %d %v", uid, ok)
	}
	if _, ok := serverOwner(head+queued, srv, cli); ok {
		t.Fatal("no LISTEN row: no answer")
	}
	if _, ok := serverOwner(head+listenRoot, srv, cli); ok {
		t.Fatal("no connection row: no answer")
	}
}

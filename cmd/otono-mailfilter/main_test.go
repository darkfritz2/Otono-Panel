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

// A recipient that does not exist bounces at once; every other refusal may pass later.
func TestIsPermanent(t *testing.T) {
	for line, want := range map[string]bool{
		`{"ok":false,"error":"reinject: 550 5.1.1 \u003cx@a.test\u003e: Recipient address rejected: User unknown in virtual mailbox table"}`: true,
		`{"ok":false,"error":"reinject: 451 4.3.0 temporary lookup failure"}`:                                                                false,
		`{"ok":false,"error":"reinject: 554 5.7.1 access denied"}`:                                                                           false,
		`{"ok":false,"error":"dial unix: connect: no such file or directory"}`:                                                               false,
	} {
		if isPermanent(line) != want {
			t.Errorf("%s: want %v", line, want)
		}
	}
}

func TestFilterAction(t *testing.T) {
	for line, want := range map[string]string{
		`{"ok":true,"result":{"action":"held-spam"}}`:        "held-spam",
		`{"ok":true,"result":{}}`:                            "done",
		`{"ok":true,"result":{"action":"a) status=sent ("}}`: "done",
	} {
		if got := filterAction(line); got != want {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
}

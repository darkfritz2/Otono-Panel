package main

import (
	"encoding/json"
	"testing"
)

// The rules for telling which held account a message comes from (outholdAccount).
func TestOutholdAccount(t *testing.T) {
	holds := map[string]outholdState{"zzhold": {Domains: []string{"held.test"}}}
	cases := []struct {
		name, sender string
		client       map[string]any
		want         string
	}{
		{"localhost SMTP, held domain", "x@held.test", map[string]any{"address": "127.0.0.1"}, "zzhold"},
		{"localhost SMTP, other domain", "x@other.test", map[string]any{"address": "127.0.0.1"}, ""},
		{"outside server, held domain", "x@held.test", map[string]any{"address": "203.0.113.9"}, ""},
		{"login of a vmail mailbox at a held domain", "x@other.test", map[string]any{"address": "203.0.113.9", "sasl": "box@held.test"}, "zzhold"},
		{"login at another domain", "x@held.test", map[string]any{"address": "203.0.113.9", "sasl": "box@other.test"}, ""},
		{"bounce from localhost", "", map[string]any{"address": "127.0.0.1"}, ""},
	}
	for _, c := range cases {
		got := outholdAccount(holds, nil, map[string]any{"client": c.client}, c.sender, "Subject: x\r\n\r\nbody")
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	root := "Received: by host (Postfix, from userid 0)\r\n\tid X; Thu, 11 Dec 2026 21:00:00 +0000\r\nSubject: x\r\n\r\nbody"
	if got := outholdAccount(holds, nil, map[string]any{"client": map[string]any{}}, "x@held.test", root); got != "" {
		t.Errorf("root pickup with a held sender domain: got %q", got)
	}
	if got := outholdAccount(nil, nil, map[string]any{"client": map[string]any{"address": "127.0.0.1"}}, "x@held.test", ""); got != "" {
		t.Errorf("no holds: got %q", got)
	}
	// A held mailbox: its login only, whatever the sender; not the account's other mail.
	boxes := map[string]boxHold{"box@acct.test": {Account: "zzacct"}}
	if got := outholdAccount(nil, boxes, map[string]any{"client": map[string]any{"address": "203.0.113.9", "sasl": "Box@acct.test"}}, "x@other.test", ""); got != "zzacct" {
		t.Errorf("held mailbox login: got %q", got)
	}
	if got := outholdAccount(nil, boxes, map[string]any{"client": map[string]any{"address": "127.0.0.1"}}, "box@acct.test", ""); got != "" {
		t.Errorf("held mailbox, no login: got %q", got)
	}
}

func TestOutholdSelect(t *testing.T) {
	if _, err := outholdSelect("zz", []string{"../x"}, ""); err == nil {
		t.Error("bad id accepted")
	}
	if _, err := outholdSelect("zz", nil, ""); err == nil {
		t.Error("empty selection accepted")
	}
	if p, err := outholdSelect("zz", []string{"00000000000000000001-0123456789ab"}, ""); err != nil || len(p) != 1 {
		t.Errorf("good id: %v %v", p, err)
	}
	m := outholdMeta{Sender: "a@x.test", Subject: "Cheap PILLS"}
	if !outholdMatch(m, "pills") || outholdMatch(m, "zzz") {
		t.Error("match")
	}
	sel := outholdQueueSel{senders: map[string]bool{"box@a.test": true}, domains: map[string]bool{"b.test": true}}
	if !sel.match("Box@A.test") || !sel.match("x@b.test") || sel.match("x@a.test") || sel.match("") {
		t.Error("queue selection")
	}
}

// 8-bit mail survives the spool byte for byte (JSON strings would turn it into U+FFFD).
func TestOutholdSpooled8bit(t *testing.T) {
	msg := "Subject: x\r\n\r\ncaf\xe9\r\n"
	raw, _ := json.Marshal(spooled("a@b.test", "c@d.test", msg))
	var m spooledMail
	if err := json.Unmarshal(raw, &m); err != nil || m.body() != msg {
		t.Fatalf("8-bit: %q %v", m.body(), err)
	}
	raw, _ = json.Marshal(spooled("a@b.test", "c@d.test", "plain"))
	var p spooledMail // fresh: Unmarshal leaves fields the JSON lacks as they were
	if err := json.Unmarshal(raw, &p); err != nil || p.body() != "plain" || p.Raw != nil {
		t.Fatalf("plain: %q", p.body())
	}
}

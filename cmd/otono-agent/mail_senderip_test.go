package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSenderIPRender(t *testing.T) {
	local := map[string]bool{"203.0.113.5": true, "203.0.113.6": true, "127.0.0.1": true}
	entries := []any{
		map[string]any{"domain": "A.example", "ip": "203.0.113.5"},
		map[string]any{"domain": "b.example", "ip": "203.0.113.6"},
		map[string]any{"domain": "c.example", "ip": "198.51.100.1"},  // not on this server
		map[string]any{"domain": "d.example", "ip": "127.0.0.1"},     // loopback
		map[string]any{"domain": "e.example", "ip": "2001:db8::1"},   // IPv6: not yet
		map[string]any{"domain": "bad\ndomain", "ip": "203.0.113.5"}, // refused
		map[string]any{"domain": "f.example", "ip": "203.0.113.5;x"}, // refused
	}
	byDomain, skipped := senderIPEntries(true, entries, local)
	if len(byDomain) != 2 || byDomain["a.example"] != "203.0.113.5" || byDomain["b.example"] != "203.0.113.6" {
		t.Fatalf("byDomain = %v", byDomain)
	}
	if strings.Join(skipped, ",") != "c.example,d.example,e.example,f.example" {
		t.Fatalf("skipped = %v", skipped)
	}
	if off, _ := senderIPEntries(false, entries, local); len(off) != 0 {
		t.Fatalf("disabled kept %v", off)
	}
	if got := senderIPMapText(byDomain); got != "@a.example otono-ip-203-0-113-5\n@b.example otono-ip-203-0-113-6\n" {
		t.Fatalf("map = %q", got)
	}
	block := senderIPBlock(map[string]bool{"203.0.113.5": true, "203.0.113.6": true}, map[string]string{"203.0.113.5": "mail5.example"})
	want := senderIPMarker + "\n" +
		"otono-ip-203-0-113-5 unix - - n - - smtp\n  -o syslog_name=postfix/otono-ip-203-0-113-5\n  -o smtp_bind_address=203.0.113.5\n  -o smtp_helo_name=mail5.example\n" +
		"otono-ip-203-0-113-6 unix - - n - - smtp\n  -o syslog_name=postfix/otono-ip-203-0-113-6\n  -o smtp_bind_address=203.0.113.6\n"
	if block != want {
		t.Fatalf("block = %q", block)
	}
	// Strip removes exactly the panel's block and keeps the admin's services and their -o lines.
	master := "smtp inet n - n - - smtpd\n  -o smtpd_tls_wrappermode=no\n\n" + block + "\nother unix - - n - - smtp\n  -o smtp_helo_name=x\n"
	got := stripSenderIPBlock(master)
	if strings.Contains(got, "otono-ip-") || strings.Contains(got, "smtp_bind_address") || !strings.Contains(got, "  -o smtpd_tls_wrappermode=no") || !strings.Contains(got, "other unix") || !strings.Contains(got, "  -o smtp_helo_name=x") {
		t.Fatalf("strip = %q", got)
	}
	if stripSenderIPBlock(got) != got {
		t.Fatal("strip is not idempotent")
	}
	// On, then off, gives the file back, also when another block was appended after ours
	// (the agent moves its filter block to the end when it starts).
	base := "smtp inet n - n - - smtpd\n# END OTONO SUBMISSION\n\n# filter\nf unix - - n - - smtpd\n"
	on := "smtp inet n - n - - smtpd\n# END OTONO SUBMISSION\n\n" + block + "\n# filter\nf unix - - n - - smtpd\n"
	if back := stripSenderIPBlock(on); back != base {
		t.Fatalf("off after on = %q", back)
	}
	if back := stripSenderIPBlock(strings.TrimRight(base, "\n") + "\n\n" + block); back != base {
		t.Fatalf("off after on (block last) = %q", back)
	}
}

// The map read back after a snapshot restore keeps only lines the panel itself would write.
func TestParseSenderIPMap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "map")
	text := senderIPMapText(map[string]string{"a.example": "203.0.113.5"}) +
		"@b.example otono-ip-203-0-113-999\n" + // not an address
		"@c.example smtp:[evil]\n" + // not ours
		"@bad_domain! otono-ip-203-0-113-6\n" +
		"@d.example otono-ip-203-0-113-06\n" + // not the canonical name of the address
		"@e.example otono-ip-203-0-113-6 extra\n"
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	got := parseSenderIPMap(path)
	if len(got) != 1 || got["a.example"] != "203.0.113.5" {
		t.Fatalf("parsed %v", got)
	}
	if len(parseSenderIPMap(filepath.Join(t.TempDir(), "missing"))) != 0 {
		t.Fatal("missing map is not empty")
	}
}

// The two blocks of master.cf are rewritten in turn: the file must not grow, and the blank
// lines that older versions left go away.
func TestMasterCfDoesNotGrow(t *testing.T) {
	block := senderIPBlock(map[string]bool{"203.0.113.5": true}, nil)
	round := func(master string) string {
		master = strings.TrimRight(stripSenderIPBlock(master), "\n") + "\n\n" + block
		return masterWithFilter(master, "no_address_mappings")
	}
	base := "smtp inet n - n - - smtpd\n\n# an admin's service\nx unix - - n - - smtp\n"
	first := round(base)
	if got := round(round(first)); got != first {
		t.Errorf("master.cf changed:\n%q\nwant\n%q", got, first)
	}
	if got := round(strings.Replace(first, "\n\n"+senderIPMarker, strings.Repeat("\n", 30)+senderIPMarker, 1)); got != first {
		t.Errorf("old blank lines stay:\n%q", got)
	}
	if !strings.HasPrefix(first, base) || strings.Contains(first, "\n\n\n") {
		t.Errorf("unexpected file:\n%q", first)
	}
}

func TestWithoutDSN(t *testing.T) {
	for in, want := range map[string]string{"": "silent-discard,dsn", "chunking, DSN": "chunking,dsn,silent-discard", "silent-discard,dsn": "silent-discard,dsn"} {
		if got := withoutDSN(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Only the panel's own services go from master.cf; an admin's line that names one of them stays.
func TestMasterCfKeepsAdminLines(t *testing.T) {
	admin := "# was otono-boxtrapper, otono-reinject and 127.0.0.1:2525, see otono-ip-x\n" +
		"submission inet n - n - - smtpd\n  -o content_filter=otono-boxtrapper\n  -o smtpd_sasl_auth_enable=yes\n" +
		"relay2525 unix - - n - - smtp\n  -o relayhost=127.0.0.1:2525\n  -o smtp_helo_name=x\n"
	ours := "127.0.0.1:2525 inet n - n - - smtpd\n\n  -o content_filter=\n# note\n  -o mynetworks=127.0.0.0/8\n" +
		"otono-ip-203-0-113-5 unix - - n - - smtp\n  -o smtp_bind_address=203.0.113.5\n"
	last := "last unix - - n - - smtp\n  -o smtp_tls_security_level=may\n"
	got := stripSenderIPBlock(masterWithFilter(admin+ours+last, "no_address_mappings"))
	filter := masterWithFilter("", "no_address_mappings")
	if want := admin + "\n# note\n" + last + "\n" + strings.TrimLeft(filter, "\n"); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	// The filter alone, with the other block behind it.
	after := masterWithFilter(filter+"\n"+senderIPMarker+"\n"+last, "no_address_mappings")
	if want := "\n" + senderIPMarker + "\n" + last + "\n" + strings.TrimLeft(filter, "\n"); strings.TrimLeft(after, "\n") != strings.TrimLeft(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", after, want)
	}
}

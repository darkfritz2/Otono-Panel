package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFromDomains(t *testing.T) {
	cases := map[string]string{
		"From: A <a@one.test>\r\n\r\nFrom: x@body.test":                        "one.test",
		"Subject: s\r\nFROM : a@One.Test, \"b\" <b@two.test>\r\n\r\n":          "one.test two.test",
		"From: a@one.test\r\nTo: t@to.test\r\nFrom: b@two.test\r\n\r\n":        "one.test two.test",
		"From: \"x@name.test\"\r\n <a@one.test>\r\nX: y@no.test\r\n\r\n":       "name.test one.test",
		"From: a@ (note) one.test\r\n\r\n":                                     "one.test",
		"From: a@(n(est)ed)one.test\r\n\r\n":                                   "one.test",
		"From: a@(\\))one.test\r\n\r\n":                                        "one.test",
		"From: a@(\\()one.test\r\n\r\n":                                        "one.test",
		"From: \" a@(c)one.test\r\n\r\n":                                       "one.test",
		"From: a@(\")one.test, b@(\")two.test\r\n\r\n":                         "one.test two.test",
		"From: \"a (\" <a@one.test> \")\"\r\n\r\n":                             "one.test",
		"From: ceo@\r\n one.test\r\n\r\n":                                      "one.test",
		"From: ceo@one.test Boss\r\n\r\n":                                      "one.test one.testboss",
		"X-From: a@no.test\r\nSubject: From: b@no.test\r\n\tc@no.test\r\n\r\n": "",
	}
	for message, want := range cases {
		if got := strings.Join(fromDomains(message), " "); got != want {
			t.Errorf("%q: got %q, want %q", message, got, want)
		}
	}
}

// Who may name which domain (wrongSender): every way mail is handed to this server.
func TestWrongSender(t *testing.T) {
	owners := map[string]string{"a.test": "zza", "b.test": "zzb"}
	now := time.Now()
	noteLocalSender("ZZQUEUEA1", "127.0.0.1", "40001", 1001, "zza", now)
	noteLocalSender("ZZQUEUER0", "127.0.0.1", "40002", 0, "", now)
	msg := func(from string) string {
		return "From: " + from + "\r\nMessage-ID: <" + from + "@x>\r\nSubject: s\r\n\r\nbody of " + from
	}
	login := func(l string) map[string]any { return map[string]any{"address": "203.0.113.9", "sasl": l} }
	local := func(queue string) map[string]any { return map[string]any{"address": "127.0.0.1", "queue": queue} }
	rootMail := "Received: by host (Postfix, from userid 0)\r\n\tid X; Thu, 11 Dec 2026 21:00:00 +0000\r\n" + msg("x@b.test")
	cases := []struct {
		name            string
		client          map[string]any
		sender, message string
		account, wrong  string
	}{
		{"mailbox, own address", login("Box@a.test"), "box@a.test", msg("box@a.test"), "zza", ""},
		{"mailbox, another domain of nobody here", login("box@a.test"), "x@else.test", msg("x@else.test"), "zza", ""},
		{"mailbox, envelope of the other account", login("box@a.test"), "x@b.test", msg("box@a.test"), "zza", "zzb"},
		{"mailbox, From of the other account", login("box@a.test"), "box@a.test", msg("Boss <ceo@B.test>"), "zza", "zzb"},
		{"mailbox, second From of the other account", login("box@a.test"), "box@a.test", "From: box@a.test\r\nFrom: ceo@b.test\r\n\r\nx", "zza", "zzb"},
		{"mailbox, subdomain is not the domain", login("box@a.test"), "box@a.test", msg("x@sub.b.test"), "zza", ""},
		{"script on local SMTP, user known, own domain", local("ZZQUEUEA1"), "web@a.test", msg("web@a.test"), "zza", ""},
		{"script, user known, sender elsewhere, own From", local("ZZQUEUEA1"), "web@host.example", msg("web@a.test"), "zza", ""},
		{"script, user known, From of the other account", local("ZZQUEUEA1"), "web@a.test", msg("ceo@b.test"), "zza", "zzb"},
		{"root on local SMTP", local("ZZQUEUER0"), "x@b.test", msg("x@b.test"), "", ""},
		{"script, user not known, all one account", local(""), "web@a.test", msg("web@a.test"), "zza", ""},
		{"script, user not known, From of the other account", local(""), "web@a.test", msg("ceo@b.test"), "zza", "zzb"},
		{"script, user not known, sender elsewhere", local("ZZNOTSEEN"), "web@host.example", msg("ceo@b.test"), "", "zzb"},
		{"script, nothing hosted", local(""), "web@host.example", msg("x@else.test"), "", ""},
		{"script, new queue id after MailScanner, known by its port", map[string]any{"address": "127.0.0.1", "queue": "ZZOTHERID", "port": "40001"}, "web@host.example", msg("web@a.test"), "zza", ""},
		{"root through sendmail", map[string]any{}, "x@b.test", rootMail, "", ""},
		{"another server", map[string]any{"address": "203.0.113.9"}, "x@b.test", msg("x@b.test"), "", ""},
	}
	for _, c := range cases {
		account, wrong := wrongSender(owners, map[string]any{"client": c.client}, c.sender, c.message, now)
		if account != c.account || wrong != c.wrong {
			t.Errorf("%s: got account %q, wrong %q; want %q, %q", c.name, account, wrong, c.account, c.wrong)
		}
	}
	if _, wrong := wrongSender(nil, map[string]any{"client": login("box@a.test")}, "x@b.test", msg("x@b.test"), now); wrong != "" {
		t.Errorf("no list of owners: got %q", wrong)
	}
	if _, ok := localSenderOf("ZZQUEUEA1", "127.0.0.1", "40001", now.Add(7*time.Hour)); ok {
		t.Error("a hand-over from the policy question is still used after seven hours")
	}

	// A redirect: the mail left zzb's own mailbox first, then zza's filter rule sends it on over
	// local SMTP. The same mail passes; one that only claims to be from zzb does not.
	sent := msg("news@b.test")
	if _, wrong := wrongSender(owners, map[string]any{"client": login("news@b.test")}, "news@b.test", sent, now); wrong != "" {
		t.Fatalf("zzb's own mail: %q", wrong)
	}
	redirected := "Received: from x\r\nX-Sieve: redirect\r\n" + sent
	if _, wrong := wrongSender(owners, map[string]any{"client": local("ZZQUEUEA1")}, "box@a.test", redirected, now); wrong != "" {
		t.Errorf("a redirect of zzb's own mail is taken for a forgery: %q", wrong)
	}
	if _, wrong := wrongSender(owners, map[string]any{"client": local("ZZQUEUEA1")}, "box@a.test", redirected, now.Add(2*time.Hour)); wrong != "zzb" {
		t.Errorf("the same mail two hours later: got %q, want zzb", wrong)
	}
	if _, wrong := wrongSender(owners, map[string]any{"client": login("box@a.test")}, "box@a.test", redirected, now); wrong != "zzb" {
		t.Errorf("a mailbox sending a copy of zzb's mail as its own: got %q, want zzb", wrong)
	}
	// The same body under another subject, recipient or reply address, or with a second Subject
	// put before the real one, is another mail.
	for _, changed := range []string{strings.Replace(sent, "Subject: s", "Subject: pay now", 1), "Reply-To: thief@else.test\r\n" + sent, "To: victim@else.test\r\n" + sent,
		"Subject: pay now\r\n" + sent, strings.Replace(sent, "Subject: s", "Subject: s\r\n pay now", 1)} {
		if _, wrong := wrongSender(owners, map[string]any{"client": local("ZZQUEUEA1")}, "box@a.test", changed, now); wrong != "zzb" {
			t.Errorf("zzb's mail sent again as %q passes as a redirect", changed)
		}
	}
	// Mail from another server with zzb's address: a redirect of it is kept (anyone can send that
	// from outside), and it is known as mail nobody here wrote.
	outside := "From: ceo@b.test\r\nMessage-ID: <o@x>\r\nSubject: o\r\n\r\nfrom outside"
	wrongSender(owners, map[string]any{"client": map[string]any{"address": "203.0.113.9"}}, "ceo@b.test", outside, now)
	if _, wrong := wrongSender(owners, map[string]any{"client": local("ZZQUEUEA1")}, "box@a.test", "X-Sieve: redirect\r\n"+outside, now); wrong != "zzb" {
		t.Errorf("a redirect of outside mail with zzb's address: got %q, want zzb", wrong)
	}
	if seen, from := passedSender(outside, now); !seen || !from {
		t.Error("mail from another server is not remembered as such")
	}
	// With the kept mail full it waits, also over several tries more than an hour apart; mail
	// that was not tried in between is forgotten after six hours.
	if !outsideWaits(outside, now.Add(70*time.Minute)) || !outsideWaits(outside, now.Add(5*time.Hour)) || !outsideWaits(outside, now.Add(10*time.Hour)) {
		t.Error("a redirect of outside mail stops waiting between two tries")
	}
	if outsideWaits(outside, now.Add(17*time.Hour)) || outsideWaits(sent, now) {
		t.Error("mail waits that is not known as mail from another server")
	}
	// A copy from outside does not turn zzb's own mail into a stranger's.
	wrongSender(owners, map[string]any{"client": map[string]any{"address": "203.0.113.9"}}, "news@b.test", sent, now)
	if seen, from := passedSender(sent, now); !seen || from {
		t.Error("a copy from outside undid the mail zzb's own account sent")
	}
}

func TestWithLocalPolicy(t *testing.T) {
	old := "check_policy_service { inet:" + sendLimitAddr + ", policy_context=local, timeout=5s, default_action=DUNNO }"
	for cur, want := range map[string]string{
		"":                                 localSenderPolicy,
		"reject_unauth_pipelining":         localSenderPolicy + ", reject_unauth_pipelining",
		old:                                localSenderPolicy,
		old + ", reject_unauth_pipelining": localSenderPolicy + ", reject_unauth_pipelining",
		localSenderPolicy:                  localSenderPolicy,
	} {
		if got := withLocalPolicy(cur); got != want {
			t.Errorf("%q became %q", cur, got)
		}
	}
}

func TestMailOwnersFile(t *testing.T) {
	old := mailOwnersFile
	mailOwnersFile = filepath.Join(t.TempDir(), "mail-owners")
	t.Cleanup(func() { mailOwnersFile = old })

	if owners, err := mailOwners(); err != nil || len(owners) != 0 {
		t.Fatalf("no file: %v %v", owners, err)
	}
	if _, err := mailOwnersSet(map[string]any{"owners": map[string]any{"A.test": "zza", "b.test": "zzb"}}); err != nil {
		t.Fatal(err)
	}
	owners, err := mailOwners()
	if err != nil || owners["a.test"] != "zza" || owners["b.test"] != "zzb" || len(owners) != 2 {
		t.Fatalf("after the first list: %v %v", owners, err)
	}
	if info, _ := os.Stat(mailOwnersFile); info == nil || info.Mode().Perm() != 0600 {
		t.Errorf("the list is readable by others: %v", info)
	}
	for _, bad := range []map[string]any{
		{"owners": map[string]any{"a.test": "root"}},
		{"owners": map[string]any{"a.test\nb.test": "zza"}},
		{"owners": map[string]any{"a.test": "zz a"}},
		{"owners": map[string]any{"a.test": 5}},
		{},
	} {
		if _, err := mailOwnersSet(bad); err == nil {
			t.Errorf("%v was taken", bad)
		}
	}
	if owners, _ := mailOwners(); len(owners) != 2 {
		t.Errorf("a refused list changed the file: %v", owners)
	}
	// The policy question: the envelope sender only.
	if got := senderPolicy("box@a.test", "", "x@b.test"); !strings.HasPrefix(got, "REJECT 5.7.1") {
		t.Errorf("mailbox of zza as x@b.test: %q", got)
	}
	if got := senderPolicy("", "zza", "x@b.test"); !strings.HasPrefix(got, "REJECT 5.7.1") {
		t.Errorf("script of zza as x@b.test: %q", got)
	}
	for _, ok := range [][3]string{{"box@a.test", "", "other@a.test"}, {"box@a.test", "", "x@else.test"}, {"", "zza", "x@a.test"}, {"", "", "x@b.test"}, {"box@a.test", "", ""}} {
		if got := senderPolicy(ok[0], ok[1], ok[2]); got != "" {
			t.Errorf("%v: %q", ok, got)
		}
	}
	// A list that cannot be read: mail waits, it is neither let through nor refused.
	if err := os.Remove(mailOwnersFile); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(mailOwnersFile, 0700); err != nil {
		t.Fatal(err)
	}
	if got := senderPolicy("box@a.test", "", "x@b.test"); !strings.HasPrefix(got, "DEFER 4.3.0") {
		t.Errorf("unreadable list: %q", got)
	}
	if kept, err := otherSenderKeep(map[string]any{"client": map[string]any{"address": "203.0.113.9", "sasl": "box@a.test"}}, "x@b.test", "r@else.test", "From: x@b.test\r\n\r\nx"); !kept || err == nil {
		t.Errorf("unreadable list in the filter: kept %v, error %v", kept, err)
	}
}

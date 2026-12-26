package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// sendLimitTest points every path at a scratch folder: the tests run on a live server.
func sendLimitTest(t *testing.T) {
	t.Helper()
	dir, file, counts := sendLimitDir, sendCountsFile, sendCounts
	t.Cleanup(func() { sendLimitDir, sendCountsFile, sendCounts = dir, file, counts })
	sendLimitDir, sendCountsFile = filepath.Join(t.TempDir(), "limits"), filepath.Join(t.TempDir(), "counts.json")
	sendCounts = &sendStats{}
}

func TestSaveSendLimit(t *testing.T) {
	sendLimitTest(t)
	// save takes the payload as it arrives, through JSON.
	save := func(raw string) error {
		var payload map[string]any
		if err := json.Unmarshal([]byte(raw), &payload); err != nil {
			t.Fatal(err)
		}
		return saveSendLimit("zzmail", payload)
	}
	want := func(what string, limit int) {
		t.Helper()
		if got := sendLimitOf("zzmail", 100); got != limit {
			t.Errorf("%s: limit %d, want %d", what, got, limit)
		}
	}
	want("nothing stored", 100)
	for _, step := range []struct {
		raw   string
		limit int
	}{{`{"mailPerHour":5}`, 5}, {`{}`, 5}, {`{"mailPerHour":0}`, 0}, {`{"mailPerHour":null}`, 100}, {`{"mailPerHour":null}`, 100}, {`{"mailPerHour":7}`, 7}} {
		if err := save(step.raw); err != nil {
			t.Errorf("%s: %v", step.raw, err)
		}
		want(step.raw, step.limit)
	}
	for _, raw := range []string{`{"mailPerHour":-1}`, `{"mailPerHour":1000001}`, `{"mailPerHour":1.5}`, `{"mailPerHour":"9"}`, `{"mailPerHour":true}`, `{"mailPerHour":1e300}`} {
		if save(raw) == nil {
			t.Errorf("%s accepted", raw)
		}
		want(raw, 7)
	}
	if saveSendLimit("../zzmail", map[string]any{"mailPerHour": 1.0}) == nil {
		t.Error("a path as a name accepted")
	}
	if err := os.WriteFile(filepath.Join(sendLimitDir, "zzmail"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	want("a damaged file", 100)
}

func TestLocalSMTPLimit(t *testing.T) {
	sendLimitTest(t)
	now := time.Now()
	ask := func(account, rcpt, n string, c smtpChecks) string {
		return localSMTPLimit(account, map[string]string{"recipient": rcpt, "recipient_count": n}, c, now)
	}
	server := smtpChecks{SendLimitPerHour: 3}
	// Mail to several counts in full, and one that does not fit is refused without counting.
	if a := ask("zzone", "", "2", server); a != "" {
		t.Error(a)
	}
	if a := ask("zzone", "", "2", server); !strings.HasPrefix(a, "DEFER 4.7.1 zzone has reached its limit of 3 ") {
		t.Errorf("over: %q", a)
	}
	if a := ask("zzone", "a@x.test", "1", server); a != "" {
		t.Errorf("the third: %q", a)
	}
	if a := ask("zzone", "a@x.test", "", server); a == "" {
		t.Error("the fourth passed")
	}
	if a := ask("zztwo", "a@x.test", "1", server); a != "" {
		t.Errorf("another account: %q", a)
	}
	// Its own number wins over the server's, also when the server has none.
	for account, limit := range map[string]float64{"zzown": 1, "zzfree": 0} {
		if err := saveSendLimit(account, map[string]any{"mailPerHour": limit}); err != nil {
			t.Fatal(err)
		}
	}
	if a := ask("zzown", "a@x.test", "1", smtpChecks{}); a != "" {
		t.Error(a)
	}
	if a := ask("zzown", "a@x.test", "1", smtpChecks{}); !strings.Contains(a, "limit of 1 ") {
		t.Errorf("own limit: %q", a)
	}
	for i := 0; i < 5; i++ {
		if a := ask("zzfree", "a@x.test", "1", server); a != "" {
			t.Fatalf("no limit: %q", a)
		}
	}
	// sendmail's mail counts under the same key (localSendLimit).
	if sendCounts.domains["local:zzone"] != 3 || sendCounts.limited["local:zzown"] != 1 {
		t.Errorf("counts %v, limited %v", sendCounts.domains, sendCounts.limited)
	}
	// Different recipients: known only for mail to one.
	spam := smtpChecks{SpamRcptPerHour: 1}
	ask("zzspam", "", "9", spam)
	ask("zzspam", "A@x.test", "1", spam)
	ask("zzspam", "a@x.test", "1", spam)
	if sendCounts.spammer("local:zzspam", 1) {
		t.Error("one recipient makes a spammer")
	}
	if ask("zzspam", "b@x.test", "1", spam); !sendCounts.spammer("local:zzspam", 1) {
		t.Error("two different recipients are over a threshold of 1")
	}
	// Too big for any hour: refused for good, and no sign that the hour's limit was reached.
	if a := ask("zzbig", "", "4", server); !strings.HasPrefix(a, "REJECT 5.7.1 zzbig ") || sendCounts.limited["local:zzbig"] != 0 {
		t.Errorf("too big: %q, limited %v", a, sendCounts.limited)
	}
	if err := renameSendLimit("zzown", "zznew"); err != nil || sendLimitOf("zznew", 9) != 1 || sendCounts.domains["local:zznew"] != 1 || sendCounts.domains["local:zzown"] != 0 {
		t.Errorf("rename: %v, counts %v", err, sendCounts.domains)
	}
	if err := renameSendLimit("zznew", "zzown"); err != nil {
		t.Fatal(err)
	}
	forgetSendLimit("zzown")
	if sendLimitOf("zzown", 9) != 9 || sendCounts.domains["local:zzown"] != 0 || sendCounts.domains["local:zzone"] != 3 {
		t.Error("a terminated account's limit or counts stayed, or another's went")
	}
}

func TestSystemMailNotCounted(t *testing.T) {
	for _, uid := range []int{0, 1, 999, 1 << 30} {
		if got := panelAccountOf(uid); got != "" {
			t.Errorf("user %d is account %q", uid, got)
		}
	}
}

func TestForbidPipelining(t *testing.T) {
	const key = "smtpd_forbid_unauth_pipelining = "
	for _, c := range []struct {
		value, set string
		want       bool
	}{{"no", "\n", true}, {"no", key + "no\n", false}, {"yes", "", false}, {"yes", key + "yes\n", false}, {"", "", false}} {
		if got := forbidPipelining(c.value, c.set); got != c.want {
			t.Errorf("%q, %q: %v", c.value, c.set, got)
		}
	}
}

func TestSubUIDOwner(t *testing.T) {
	table := "zzone:524288:65536\nbroken\nzztwo:589824:65536\nzzbad:0:4000000\n"
	for uid, want := range map[int]string{524287: "", 524288: "zzone", 589823: "zzone", 589824: "zztwo", 655360: "", 5: ""} {
		if got := subUIDOwner(table, uid); got != want {
			t.Errorf("%d: %q, want %q", uid, got, want)
		}
	}
}

func TestSendCountsKept(t *testing.T) {
	sendLimitTest(t)
	now := time.Unix(3600*500000+10, 0)
	sendCounts.count(now, "local:zz", "local:zz", "a@x.test", 2, 2, 5)
	sendCounts.count(now, "local:zz", "local:zz", "a@x.test", 1, 2, 5)
	sendCounts.save()
	raw, err := os.ReadFile(sendCountsFile)
	if err != nil || strings.Contains(string(raw), "x.test") {
		t.Fatalf("saved %s (%v), want counts without recipients", raw, err)
	}
	after := &sendStats{}
	after.load(now.Add(time.Minute))
	if after.domains["local:zz"] != 2 || after.limited["local:zz"] != 2 || !after.count(now, "local:zz", "local:zz", "b@x.test", 1, 2, 5) {
		t.Errorf("after a restart: %+v", after)
	}
	next := &sendStats{}
	next.load(now.Add(time.Hour))
	if next.count(now.Add(time.Hour), "local:zz", "local:zz", "b@x.test", 1, 2, 5) {
		t.Error("counts of the last hour were loaded")
	}
	for _, damaged := range []string{"", "null", "{", `{"hour":500000,"counts":null}`} {
		if err := os.WriteFile(sendCountsFile, []byte(damaged), 0600); err != nil {
			t.Fatal(err)
		}
		s := &sendStats{}
		s.load(now)
		if s.count(now, "local:zz", "local:zz", "b@x.test", 1, 2, 5) {
			t.Errorf("%q refuses mail", damaged)
		}
	}
}

func TestSocketUserHalfClosed(t *testing.T) {
	at := func(state, uid string) bool {
		_, ok := socketUser("   0: 0100007F:9C40 0100007F:0019 "+state+" 00000000:00000000 00:00000000 00000000  "+uid+"        0 1 1", net.IPv4(127, 0, 0, 1), 40000, net.IPv4(127, 0, 0, 1), 25)
		return ok
	}
	if !at("01", "0") || !at("04", "5003") || !at("05", "5003") {
		t.Error("an open or half-closed connection was not found")
	}
	if at("05", "0") || at("06", "5003") {
		t.Error("a closed connection names a user")
	}
}

package main

import (
	"compress/gzip"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMailLogFiles(t *testing.T) {
	base := filepath.Join(t.TempDir(), "maillog")
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	day := func(n int) time.Time { return now.AddDate(0, 0, -n) }
	put := func(name string, last time.Time, first string) {
		t.Helper()
		f, err := os.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		var w io.WriteCloser = f
		if strings.HasSuffix(name, ".gz") {
			w = gzip.NewWriter(f)
		}
		fmt.Fprintf(w, "%s h postfix/qmgr[1]: X: %s\n", first, filepath.Base(name))
		w.Close()
		f.Close()
		if err := os.Chtimes(name, last, last); err != nil {
			t.Fatal(err)
		}
	}
	put(base+"-20261212.gz", day(14), "Dec  6 00:00:01")
	put(base+"-20261219", day(7), "Dec 12 00:00:01")
	put(base, now, "Dec 19 00:00:01")
	put(base+"-old", day(1), "Dec 25 00:00:01") // not logrotate's
	if err := os.Symlink("/etc/passwd", base+"-20261220"); err != nil {
		t.Fatal(err)
	}
	files := mailLogFiles(base)
	if len(files) != 3 {
		t.Fatalf("files %+v", files)
	}
	for _, c := range []struct {
		from, to time.Time
		want     string
	}{
		{day(3), now, "maillog"},
		{day(6), now, "maillog"}, // five days earlier too: the first line of the file before is older
		{day(10), now, "maillog-20261219 maillog"},
		{day(20), now, "maillog-20261212.gz maillog-20261219 maillog"},
		{day(20), day(10), "maillog-20261212.gz maillog-20261219"},
		{day(20), day(15), "maillog-20261212.gz"},
	} {
		r, cut, done, err := mailLogOpen(files, c.from, c.to, now, mailLogMax)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(r)
		done()
		got := []string{}
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			got = append(got, line[strings.LastIndex(line, " ")+1:])
		}
		if strings.Join(got, " ") != c.want || cut || err != nil {
			t.Errorf("%s to %s: read %v, cut %v, %v", c.from, c.to, got, cut, err)
		}
	}
	if at := mailLogStart(files, now); at.Month() != time.December || at.Day() != 6 {
		t.Errorf("the log starts %s", at)
	}
	r, cut, done, err := mailLogOpen(files, day(20), now, now, 60)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	if raw, _ := io.ReadAll(r); !cut || !strings.HasPrefix(string(raw), "Dec 19") || strings.Count(string(raw), "\n") != 1 {
		t.Errorf("of too much log the newest is read: cut %v, %q", cut, raw)
	}
	// Lines left out of the days before the time asked for are no loss to report.
	if _, cut, done, err := mailLogOpen(files, day(10), now, now, 60); err != nil || cut {
		t.Errorf("early lines count: %v %v", cut, err)
	} else {
		done()
	}
}

func TestLocalSender(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ask := map[string]string{"protocol_state": "DATA", "client_address": "127.0.0.1", "server_address": "127.0.0.1",
		"client_port": fmt.Sprint(c.LocalAddr().(*net.TCPAddr).Port), "server_port": fmt.Sprint(l.Addr().(*net.TCPAddr).Port)}
	if got, want := localSenderAction(ask), fmt.Sprintf("WARN otono-uid=%d", os.Getuid()); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	for key, value := range map[string]string{"sasl_username": "a@b.test", "client_address": "192.0.2.1", "client_port": "1", "server_address": "127.0.0.2", "server_port": "1", "protocol_state": "RCPT"} {
		old := ask[key]
		ask[key] = value
		if got := localSenderAction(ask); got != "DUNNO" {
			t.Errorf("with %s=%s: %q", key, value, got)
		}
		ask[key] = old
	}
	// ::ffff:127.0.0.1:40000 to port 25, from a program that opens IPv6 sockets.
	line := "   0: 0000000000000000FFFF00000100007F:9C40 0000000000000000FFFF00000100007F:0019 01 00000000:00000000 00:00000000 00000000  5003        0 1 1"
	if uid, ok := socketUser(line, net.ParseIP("127.0.0.1"), 40000, net.ParseIP("127.0.0.1"), 25); !ok || uid != 5003 {
		t.Errorf("IPv4 through an IPv6 socket: %d %v", uid, ok)
	}
}

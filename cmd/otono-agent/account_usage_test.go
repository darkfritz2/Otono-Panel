package main

import (
	"strings"
	"testing"
	"time"
)

func TestTrafficLine(t *testing.T) {
	for line, want := range map[string]int64{
		`1.2.3.4 - - [19/Dec/2026:08:31:00 +0200] "GET / HTTP/1.1" 200 1234 "-" "x"`:                           1234,
		`1.2.3.4 - - [19/Dec/2026:08:31:00 +0200] "GET /\" 200 9 HTTP/1.1" 200 5 "-" "x"`:                      5,
		`1.2.3.4 - a [01/Jan/2020:00:00:00 x] \"b [19/Dec/2026:08:31:00 +0200] "GET / HTTP/1.1" 401 7 "-" "x"`: 7,
		`1.2.3.4 - - [19/Dec/2026:08:31:00 +0200] "GET / HTTP/1.1" 304 - "-" "x"`:                              -1,
		`1.2.3.4 - - [19/Dec/2026:08:31:00 +0200] "GET / HTTP/1.1`:                                             -1,
		`nonsense`: -1,
	} {
		day, bytes, ok := trafficLine(line)
		if ok != (want >= 0) || ok && (bytes != want || day != "2026-12-19") {
			t.Errorf("%s: got %s %d %v, want %d", line, day, bytes, ok, want)
		}
	}
}

func TestAddTraffic(t *testing.T) {
	now := time.Now()
	at := func(d time.Time, size string) string {
		return `1.1.1.1 - - [` + d.Format("02/Jan/2006:15:04:05 -0700") + `] "GET / HTTP/1.1" 200 ` + size + ` "-" "x"` + "\n"
	}
	log := at(now.AddDate(0, 0, -3), "100") + at(now.AddDate(0, 0, -1), "10") + strings.Repeat("a", 200<<10) + "\n" +
		at(now, "1") + at(now, "2") + at(now.AddDate(0, 0, 2), "1000") + strings.TrimSpace(at(now, "5000"))
	days := map[string]int64{}
	addTraffic(strings.NewReader(log), now.AddDate(0, 0, -1), days)
	if len(days) != 2 || days[now.Format("2006-01-02")] != 3 || days[now.AddDate(0, 0, -1).Format("2006-01-02")] != 10 {
		t.Errorf("got %v", days)
	}
}

package main

import (
	"strings"
	"testing"
)

func TestOLSLogLines(t *testing.T) {
	if conf := olsLogBlocks("a_test"); !strings.Contains(conf, `logFormat               %h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i"`+"\n") {
		t.Errorf("log format:\n%s", conf)
	}
	line := `192.0.2.7 - - [23/Dec/2026:16:03:28 +0000] "GET /x HTTP/1.1" 200 28 "-" "curl/8"`
	for _, text := range []string{line, `"` + line + `"`} { // the second as older configs wrote it
		if m := accessLogRe.FindStringSubmatch(text); m == nil || m[1] != "192.0.2.7" || m[7] != "curl/8" {
			t.Errorf("web stats: %q", m)
		}
		if m := detectLogRe.FindStringSubmatch(text); m == nil || m[1] != "192.0.2.7" {
			t.Errorf("detections: %q", m)
		}
		if m := combinedRE.FindStringSubmatch(text); m == nil || m[1] != "192.0.2.7" || m[3] != "curl/8" {
			t.Errorf("bots: %q", m)
		}
		if day, bytes, ok := trafficLine(text); !ok || day != "2026-12-23" || bytes != 28 {
			t.Errorf("traffic: %s %d %v", day, bytes, ok)
		}
	}
}

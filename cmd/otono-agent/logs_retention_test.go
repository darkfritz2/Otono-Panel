package main

import (
	"strings"
	"testing"
)

func TestLogRetentionRender(t *testing.T) {
	conf := "# see man logrotate { braces }\nweekly\n\n# keep 4 weeks\nrotate 4\n\ncreate\n\n#compress\n\ninclude /etc/logrotate.d\n\n/var/log/x {\n    monthly\n    rotate 9\n}\n"
	r := logRetentionParse(conf)
	if r.Period != "weekly" || r.Rotate != 4 || r.Compress {
		t.Fatalf("parse %+v", r)
	}
	out := logRetentionRender(conf, logRetention{Period: "daily", Rotate: 30, Compress: true})
	if got := logRetentionParse(out); got != (logRetention{Period: "daily", Rotate: 30, Compress: true}) {
		t.Fatalf("round trip %+v\n%s", got, out)
	}
	// A rule's own settings stay.
	if !strings.Contains(out, "/var/log/x {\n    monthly\n    rotate 9\n}") || !strings.Contains(out, "include /etc/logrotate.d") {
		t.Fatalf("block changed:\n%s", out)
	}
	// Missing defaults are added at the top.
	if out := logRetentionRender("include /etc/logrotate.d\n", logRetention{Period: "monthly", Rotate: 12}); !strings.HasPrefix(out, "monthly\nrotate 12\ninclude") {
		t.Fatalf("added:\n%s", out)
	}
}

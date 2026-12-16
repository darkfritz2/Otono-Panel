package main

import (
	"fmt"
	"strings"
	"testing"
)

// runStream hands only dnf's meaningful lines to the sink and still returns all output.
func TestRunStream(t *testing.T) {
	var got []string
	sink := func(format string, args ...any) { got = append(got, fmt.Sprintf(format, args...)) }
	out, err := runStream(10e9, sink, "sh", "-c", `printf 'Installing:\n noise 45%%\n  Installing       : lsphp83-1.x86_64   1/2\nComplete!\n'`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, "|") != "Installing:|Installing       : lsphp83-1.x86_64   1/2|Complete!" || !strings.Contains(out, "noise") {
		t.Errorf("lines %q, out %q", got, out)
	}
	if _, err := runStream(10e9, sink, "sh", "-c", "exit 3"); err == nil {
		t.Error("exit 3 gave no error")
	}
}

// The log keeps its last slot for the final line.
func TestProgressLogCap(t *testing.T) {
	var p progressLog
	p.start("x")
	for i := 0; i < 2*progressMaxLines; i++ {
		p.step("line %d", i)
	}
	p.end(nil)
	snap := p.snapshot()
	lines := snap["log"].([]string)
	if len(lines) != progressMaxLines || !strings.HasSuffix(lines[len(lines)-1], " done") || snap["busy"] != false {
		t.Errorf("%d lines, last %q", len(lines), lines[len(lines)-1])
	}
}

func TestLineWriter(t *testing.T) {
	var got []string
	l := &lineWriter{onLine: func(s string) { got = append(got, s) }}
	_, _ = l.Write([]byte("a\nb"))
	_, _ = l.Write([]byte("c\nd"))
	l.flush()
	if strings.Join(got, "|") != "a|bc|d" {
		t.Fatalf("lines: %q", got)
	}
}

func TestJobProgress(t *testing.T) {
	payload := map[string]any{"_job": float64(987654)}
	jobStep(payload, "not yet") // no entry before dispatch: dropped
	if jobOf(payload) == nil {
		t.Fatal("no job entry")
	}
	jobStep(payload, "one")
	jobStep(payload, "two")
	jobPercent(payload, 140)
	res, err := jobProgressOp(map[string]any{"job": float64(987654)})
	if err != nil {
		t.Fatal(err)
	}
	lines := res["lines"].([]string)
	if len(lines) != 2 || !strings.HasSuffix(lines[1], "two") || res["percent"] != 100 {
		t.Fatalf("progress: %v", res)
	}
	jobStep(payload, "three")
	res, _ = jobProgressOp(map[string]any{"job": float64(987654)})
	if lines := res["lines"].([]string); len(lines) != 1 || !strings.HasSuffix(lines[0], "three") {
		t.Fatalf("lines handed out twice: %v", res)
	}
	if jobOf(map[string]any{"_job": "1"}) != nil || jobOf(map[string]any{"_job": float64(1.5)}) != nil {
		t.Fatal("bad job ids accepted")
	}
	if _, err := jobProgressOp(map[string]any{}); err == nil {
		t.Fatal("missing job accepted")
	}
}

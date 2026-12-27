package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// unitRun hands only dnf's meaningful lines to the sink and still returns all output. It needs root
// and systemd.
func TestUnitRun(t *testing.T) {
	if os.Geteuid() != 0 || !fileExists("/run/systemd/system") {
		t.Skip("needs root and systemd")
	}
	var got []string
	sink := func(format string, args ...any) { got = append(got, fmt.Sprintf(format, args...)) }
	out, err := unitRun(10*time.Second, sink, nil, "sh", "-c", `printf 'Installing:\n noise 45%%\n  Installing       : lsphp83-1.x86_64   1/2\nComplete!\n'`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, "|") != "Installing:|Installing       : lsphp83-1.x86_64   1/2|Complete!" || !strings.Contains(out, "noise") {
		t.Errorf("lines %q, out %q", got, out)
	}
	if out, err := unitRun(10*time.Second, nil, nil, "sh", "-c", "echo why >&2; exit 3"); err == nil || out != "why" {
		t.Errorf("exit 3: %q %v", out, err)
	}
	if _, err := unitRun(time.Second, nil, nil, "sleep", "20"); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("time limit: %v", err)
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

// Installs OTONO_DNF_TEST, a package with a setuid file of root that is not installed yet ("at"; not
// "screen", which any install leaves without its setgid bit). Run it
// in the agent's sandbox: systemd-run --pipe --wait -p RestrictSUIDSGID=true --setenv=OTONO_DNF_TEST=...
// and the test binary in /usr/local/bin, where systemd may start it.
func TestDnfOutsideSandbox(t *testing.T) {
	pkg := os.Getenv("OTONO_DNF_TEST")
	if pkg == "" {
		t.Skip("OTONO_DNF_TEST is not set")
	}
	if _, err := dnfGuarded(5*time.Minute, installSections, "install", pkg); err != nil {
		t.Fatal(err)
	}
	if out, err := runFor(time.Minute, "rpm", "-V", pkg); err != nil {
		t.Errorf("rpm -V: %s", out)
	}
}

package main

import (
	"errors"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// fastCopies makes the guard look every 50 ms; 1 MB counts as activity: starting a small program again
// and again (sleep) reads up to a few hundred KB on some systems.
func fastCopies(t *testing.T) {
	tick, step, most := copyTick, copyStep, copyMax
	copyTick, copyStep = 50*time.Millisecond, 1_000_000
	t.Cleanup(func() { copyTick, copyStep, copyMax = tick, step, most })
}

func TestCopyStopsOnlyWhenNothingMoves(t *testing.T) {
	fastCopies(t)
	const quiet = 700 * time.Millisecond
	run := func(script string) (string, error, time.Duration) {
		start := time.Now()
		out, err := copyOutput(newCopyClock(), quiet, "sh", "-c", script)
		return string(out), err, time.Since(start)
	}
	// Runs three times as long as it may be quiet, and moves data all the time.
	out, err, took := run("for i in 1 2 3 4 5 6 7 8 9 10; do head -c 2000000 /dev/zero | cat > /dev/null; sleep 0.2; done; echo whole")
	if err != nil || out != "whole\n" || took < 2*quiet {
		t.Errorf("a copy that moves: %q %v after %s", out, err, took)
	}
	// Alive without data, in a child too: both end, and the reason is in the output.
	out, err, took = run("echo begun; sleep 30 & wait")
	if err == nil || !strings.Contains(err.Error(), "no data moved") || !strings.HasPrefix(out, "begun\n") || !strings.Contains(out, "no data moved") || took > 5*time.Second {
		t.Errorf("a copy that hangs: %q %v after %s", out, err, took)
	}
	// Keepalives are not data.
	if out, err, took = run("while :; do echo ping; sleep 0.1; done"); err == nil || took > 5*time.Second {
		t.Errorf("a trickle: %v after %s", err, took)
	}
	// A failure of the command stays its own.
	if _, err, _ = run("exit 3"); err == nil || err.Error() != "exit status 3" {
		t.Errorf("a command that fails: %v", err)
	}
	copyMax = 500 * time.Millisecond
	if _, err, took = run("while :; do head -c 200000 /dev/zero | cat > /dev/null; done"); err == nil || !strings.Contains(err.Error(), "stopped after") || took > 5*time.Second {
		t.Errorf("a copy past the last limit: %v after %s", err, took)
	}
}

// One side of a pipeline rests while the other works: they share the clock.
func TestCopyClockIsShared(t *testing.T) {
	fastCopies(t)
	clock := newCopyClock()
	cmd := exec.Command("sleep", "1.5")
	wait, err := startCopy(clock, 500*time.Millisecond, cmd)
	if err != nil {
		t.Fatal(err)
	}
	stop := time.After(1400 * time.Millisecond)
	for busy := true; busy; {
		_, _ = io.Copy(io.Discard, io.LimitReader(clockReader{zeros{}, clock}, 300_000))
		select {
		case <-stop:
			busy = false
		case <-time.After(50 * time.Millisecond):
		}
	}
	if err := wait(); err != nil {
		t.Errorf("stopped while the operation moved data: %v", err)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { return len(p), nil }

func TestJobProgressTellsActivity(t *testing.T) {
	payload := map[string]any{"_job": float64(987654321)}
	j := jobOf(payload)
	clock := newCopyClock()
	payload[copyClockKey] = clock
	j.setClock(clock)
	ask := func() map[string]any {
		out, err := jobProgressOp(map[string]any{"job": float64(987654321)})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	clock.last = time.Now().Add(-time.Minute)
	counter := newStepWriter(payload, clock, "copying the files", 10<<30, 0, 100)
	_, _ = counter.Write(make([]byte, 3<<20))
	out := ask()
	if idle, _ := out["idle"].(float64); idle > 5 || out["status"] != "copying the files: 3.0 MB of 10.0 GB" {
		t.Errorf("during a copy: %v", out)
	}
	// The log keeps room, whatever the size: 1000 GB in steps of 1 GB.
	counter.total = 1000 << 30
	for i := 0; i < 1000; i++ {
		counter.done.Add(1<<30 - 1)
		_, _ = counter.Write([]byte{0})
	}
	if n := len(ask()["lines"].([]string)); n < 10 || n > 110 {
		t.Errorf("%d lines for one copy", n)
	}
	jobStep(payload, "next")
	if out := ask(); out["status"] != "" {
		t.Errorf("after the copy: %v", out)
	}
	// Another job's call an hour later does not forget the one that runs.
	j.touched = time.Now().Add(-2 * time.Hour)
	jobOf(map[string]any{"_job": float64(987654322)})
	if _, known := ask()["idle"]; !known {
		t.Error("the progress of a running call was dropped")
	}
	// An earlier call of the job that ends late leaves the running one's clock.
	j.dropClock(newCopyClock())
	if _, known := ask()["idle"]; !known {
		t.Error("another call's end took the clock")
	}
	j.dropClock(clock)
	if _, known := ask()["idle"]; known {
		t.Error("idle outside a long operation")
	}
}

// A restic that hangs still writes its status lines, which the process counters show as data.
func TestResticActivity(t *testing.T) {
	clock := newCopyClock()
	heard := resticActivity(clock)
	line := strings.Repeat("x", 199)
	past := time.Now().Add(-time.Hour)
	clock.last = past
	for range 20_000 {
		clock.add(int64(len(line) + 1)) // what the sampler saw
		heard(line, 5000)
	}
	if clock.last != past {
		t.Error("status lines count as activity")
	}
	heard(line, 5000+copyStep*2)
	if clock.last == past {
		t.Error("files that restic went through do not count")
	}
}

// The reason survives a buffer that is full of warnings.
func TestAddReason(t *testing.T) {
	out := &cappedBuffer{limit: 10}
	_, _ = out.Write([]byte("0123456789abc"))
	addReason(out, errors.New("stopped: no data moved"))
	if out.String() != "0123456789\nstopped: no data moved" {
		t.Errorf("output %q", out.String())
	}
}

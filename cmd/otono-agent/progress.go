package main

// Progress logs for long server changes (PHP version installs, the LiteSpeed Enterprise
// install): one timestamped line per step, plus dnf's own output lines, read by the panel
// while the change runs. The logs live in memory and end with an agent restart.

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const progressMaxLines = 500

type progressLog struct {
	sync.Mutex
	title string
	busy  bool
	err   string
	lines []string
}

var (
	phpProgress  progressLog // php.stack: repositories, PHP versions
	lswsProgress progressLog // lsws: the LiteSpeed Enterprise install
)

// start empties the log for a new change.
func (p *progressLog) start(title string) {
	p.Lock()
	p.title, p.busy, p.err, p.lines = title, true, "", nil
	p.Unlock()
	p.step("%s started", title)
}

// step adds a line; the last slot is kept for the final line.
func (p *progressLog) step(format string, args ...any) {
	p.Lock()
	defer p.Unlock()
	if len(p.lines) < progressMaxLines-1 {
		p.lines = append(p.lines, time.Now().Format("15:04:05")+" "+fmt.Sprintf(format, args...))
	}
}

// end closes the log with "done" or the error.
func (p *progressLog) end(err error) {
	line := "done"
	if err != nil {
		line = "failed: " + err.Error()
	}
	p.Lock()
	defer p.Unlock()
	p.busy = false
	if err != nil {
		p.err = err.Error()
	}
	p.lines = append(p.lines, time.Now().Format("15:04:05")+" "+line)
}

// snapshot is the log as the status actions return it.
func (p *progressLog) snapshot() map[string]any {
	p.Lock()
	defer p.Unlock()
	return map[string]any{"title": p.title, "busy": p.busy, "error": p.err, "log": append([]string{}, p.lines...)}
}

// stepFunc adds a line to a progress log.
type stepFunc func(format string, args ...any)

// dnfSink receives dnf's output lines while a logged change runs (nil: none). Its users
// hold serverToolMu, so one change at a time sets it.
var dnfSink atomic.Pointer[stepFunc]

// withDNFSink runs fn with dnf's output lines going to step.
func withDNFSink(step stepFunc, fn func() error) error {
	dnfSink.Store(&step)
	defer dnfSink.Store(nil)
	return fn()
}

// dnfLineRE keeps the dnf lines worth showing: what it downloads, installs or removes, and
// its summary. Progress bars and blank lines are dropped.
var dnfLineRE = regexp.MustCompile(`^\s*(\[\d+/\d+\]|Installing|Upgrading|Removing|Erasing|Downloading|Running|Verifying|Installed|Removed|Upgraded|Complete!|Transaction|Total|Importing|Error|Problem)`)

// lineWriter hands each complete line written to it to onLine (Write is called from one
// goroutine, the exec copier). A line over 1 MB is dropped.
type lineWriter struct {
	onLine  func(string)
	partial []byte
}

func (l *lineWriter) Write(p []byte) (int, error) {
	l.partial = append(l.partial, p...)
	for {
		i := bytes.IndexByte(l.partial, '\n')
		if i < 0 {
			break
		}
		l.onLine(string(l.partial[:i]))
		l.partial = l.partial[i+1:]
	}
	if len(l.partial) > 1<<20 {
		l.partial = nil
	}
	return len(p), nil
}

// flush hands over a last line without a newline.
func (l *lineWriter) flush() {
	if len(l.partial) > 0 {
		l.onLine(string(l.partial))
		l.partial = nil
	}
}

// unitGrace is how long a command may take to finish or roll back after its time is up.
const unitGrace = 3 * time.Minute

// unitRun runs a command in a unit that systemd starts, waits for it and returns its output; each
// line also goes to sink (or nil) as it comes. A child of the agent inherits the agent's sandbox,
// where RestrictSUIDSGID refuses every setuid or setgid file. The output goes through a file:
// SELinux does not let systemd write to a service's pipe, so systemd-run --pipe fails here (it works
// from a shell). The unit ends itself, since stopping systemd-run would leave the command running.
func unitRun(timeout time.Duration, sink stepFunc, properties []string, command ...string) (string, error) {
	dir, err := os.MkdirTemp("/run", "otono-unit-") // 0700, root
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "out")
	full := []string{"--quiet", "--wait", "--collect", "--service-type=exec", "--setenv=LC_ALL=C", fmt.Sprintf("--property=RuntimeMaxSec=%d", int(timeout.Seconds())),
		"--property=StandardOutput=truncate:" + path, "--property=StandardError=inherit"}
	full = append(append(append(full, properties...), "--"), command...)
	start := time.Now()
	var note string
	done := make(chan error, 1)
	go func() {
		var err error
		note, err = runFor(timeout+unitGrace, "systemd-run", full...)
		done <- err
	}()
	var out strings.Builder
	lines := &lineWriter{onLine: func(line string) {
		if sink != nil && dnfLineRE.MatchString(line) {
			sink("%s", strings.TrimSpace(line))
		}
	}}
	var file *os.File
	follow := func() {
		if file == nil {
			if file, _ = os.Open(path); file == nil {
				return // the unit has not started yet
			}
		}
		_, _ = io.Copy(io.MultiWriter(&out, lines), file)
	}
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for running := true; running; {
		select {
		case err = <-done:
			running = false
		case <-tick.C:
		}
		follow()
	}
	lines.flush()
	if file != nil {
		file.Close()
	}
	text := strings.TrimSpace(out.String() + "\n" + note) // note: why systemd-run could not start it
	if err != nil && time.Since(start) >= timeout {
		return text, fmt.Errorf("%s timed out", command[0])
	}
	return text, err
}

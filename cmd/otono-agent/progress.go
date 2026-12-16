package main

// Progress logs for long server changes (PHP version installs, the LiteSpeed Enterprise
// install): one timestamped line per step, plus dnf's own output lines, read by the panel
// while the change runs. The logs live in memory and end with an agent restart.

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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

// runStream is runFor that also hands each output line to sink as it comes.
func runStream(timeout time.Duration, sink stepFunc, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 2 * time.Minute
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	var out strings.Builder
	done := make(chan struct{})
	go func() {
		defer close(done)
		scanner := bufio.NewScanner(pr)
		scanner.Buffer(make([]byte, 64<<10), 1<<20)
		for scanner.Scan() {
			line := scanner.Text()
			out.WriteString(line + "\n")
			if dnfLineRE.MatchString(line) {
				sink("%s", strings.TrimSpace(line))
			}
		}
		_, _ = io.Copy(io.Discard, pr) // a line over 1 MB: keep the pipe drained
	}()
	err := cmd.Run()
	pw.Close()
	<-done
	if ctx.Err() != nil {
		return strings.TrimSpace(out.String()), fmt.Errorf("%s timed out", name)
	}
	return strings.TrimSpace(out.String()), err
}

package main

// Limits for copies of any size (backups, restores, imports, moves, conversions). A copy is not
// stopped because it runs long, only because nothing moves any more: the bytes that its programs
// read and write are counted, so a program that is alive but hangs is still caught.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"otonopanel/v3/internal/agent"
)

const (
	// copyQuiet is how long a copy of files may move nothing.
	copyQuiet = 30 * time.Minute
	// workQuiet is for work that is silent for long on this side while it goes on: MariaDB builds
	// an index, restic compares unchanged files, a backup server reads a copy for its checksum.
	workQuiet = 5 * time.Hour
)

// Variables for the tests.
var (
	copyTick = 15 * time.Second
	// copyStep is how much must move to count as activity: the keepalives of an SSH connection
	// whose other side hangs are bytes too, about 25 KB in copyQuiet.
	copyStep int64 = 1 << 20
	copyMax        = agent.LongOpMax // a trickle does not run for ever
)

// copyClock knows when the copies of one operation last moved data. All programs of an operation
// share it: in a pipeline one side may rest while the other still reads.
type copyClock struct {
	mu      sync.Mutex
	last    time.Time
	pending int64
	counter *stepWriter // the copy being shown, nil when none counts its bytes
}

func newCopyClock() *copyClock { return &copyClock{last: time.Now()} }

// copyClockKey is where dispatch puts the clock in the payload of a long operation. A caller cannot
// send one: JSON makes no *copyClock.
const copyClockKey = "_clock"

// clockOf returns the clock of the operation, or one of its own for a call without.
func clockOf(payload map[string]any) *copyClock {
	if c, ok := payload[copyClockKey].(*copyClock); ok {
		return c
	}
	return newCopyClock()
}

// add counts n bytes moved.
func (c *copyClock) add(n int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending += n; c.pending >= copyStep {
		c.pending, c.last = 0, time.Now()
	}
}

// touch marks activity: a step of the operation began.
func (c *copyClock) touch() {
	c.mu.Lock()
	c.pending, c.last = 0, time.Now()
	c.mu.Unlock()
}

func (c *copyClock) idle() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Since(c.last)
}

func (c *copyClock) show(w *stepWriter) {
	c.mu.Lock()
	c.counter = w
	c.mu.Unlock()
}

// status is the copy being shown, with its bytes ("" when none).
func (c *copyClock) status() string {
	c.mu.Lock()
	w := c.counter
	c.mu.Unlock()
	if w == nil {
		return ""
	}
	return w.status()
}

// guard calls kill when nothing moved for quiet, or after copyMax. sample, when set, returns the
// bytes moved since its last call. stop ends the guard and says why it stopped the copy, nil when
// it did not; call it once.
func (c *copyClock) guard(quiet time.Duration, sample func() int64, kill func()) (stop func() error) {
	c.touch()
	started := time.Now()
	done, ended := make(chan struct{}), make(chan error, 1)
	go func() {
		tick := time.NewTicker(copyTick)
		defer tick.Stop()
		for {
			select {
			case <-done:
				ended <- nil
				return
			case <-tick.C:
			}
			if sample != nil {
				c.add(sample())
			}
			var why error
			if c.idle() > quiet {
				why = fmt.Errorf("stopped: no data moved for %d minutes", int(quiet.Minutes()))
			} else if time.Since(started) > copyMax {
				why = fmt.Errorf("stopped after %d days", int(copyMax.Hours()/24))
			}
			if why != nil {
				kill()
				ended <- why
				return
			}
		}
	}()
	return func() error {
		close(done)
		return <-ended
	}
}

// startCopy starts cmd under the clock's guard; call the returned function once instead of cmd.Wait.
func startCopy(clock *copyClock, quiet time.Duration, cmd *exec.Cmd) (wait func() error, err error) {
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = time.Minute // a child that outlives it must not hold the output open
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	tree := processTree(cmd.Process.Pid)
	stop := clock.guard(quiet, treeSampler(tree), func() {
		for _, p := range tree() {
			_ = syscall.Kill(p, syscall.SIGKILL)
		}
	})
	return func() error {
		err := cmd.Wait()
		if why := stop(); why != nil && err != nil {
			return why
		}
		return err
	}, nil
}

// runCopy is cmd.Run under the clock's guard.
func runCopy(clock *copyClock, quiet time.Duration, cmd *exec.Cmd) error {
	wait, err := startCopy(clock, quiet, cmd)
	if err != nil {
		return err
	}
	return wait()
}

// copyOutput is exec.Command(name, args...).CombinedOutput() under the clock's guard; the output ends
// with the reason when the guard stopped it, as callers show the output.
func copyOutput(clock *copyClock, quiet time.Duration, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	return copyCmdOutput(clock, quiet, cmd)
}

func copyCmdOutput(clock *copyClock, quiet time.Duration, cmd *exec.Cmd) ([]byte, error) {
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := runCopy(clock, quiet, cmd)
	if err != nil && strings.HasPrefix(err.Error(), "stopped") {
		fmt.Fprintf(&out, "\n%v", err)
	}
	return out.Bytes(), err
}

// userCopy is userRunIO without a time limit, under the clock's guard. The reason of a stop goes to
// stderr too, as callers show that.
func userCopy(clock *copyClock, quiet time.Duration, username, home string, stdin io.Reader, stdout, stderr io.Writer, args ...string) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := func() error { return nil }
	err := userRunCtx(ctx, username, home, nil, stdin, stdout, stderr, func(pid int) {
		stop = clock.guard(quiet, treeSampler(processTree(pid)), cancel)
	}, args...)
	if why := stop(); why != nil && err != nil {
		addReason(stderr, why)
		return why
	}
	return err
}

// addReason ends stderr with why, also a buffer that is full of tar's warnings.
func addReason(stderr io.Writer, why error) {
	if b, ok := stderr.(*cappedBuffer); ok {
		b.limit = len(b.buf) + 200
	}
	fmt.Fprintf(stderr, "\n%v", why)
}

// clockReader counts what is read through it, for data the agent itself copies.
type clockReader struct {
	r     io.Reader
	clock *copyClock
}

func (r clockReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	r.clock.add(int64(n))
	return n, err
}

// procStat returns the fields of /proc/<pid>/stat from the state on: [1] is the parent, [19] the
// start time. "pid (name) state ppid ...": the name may hold spaces and brackets.
func procStat(pid int) []string {
	raw, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	f := strings.Fields(string(raw[bytes.LastIndexByte(raw, ')')+1:]))
	if len(f) < 20 {
		return nil
	}
	return f
}

// processTree returns a function that lists pid and everything below it, nothing once pid is gone.
// The start time tells it from a later process that got the same number.
func processTree(pid int) func() []int {
	first := procStat(pid)
	return func() []int {
		if now := procStat(pid); first == nil || now == nil || now[19] != first[19] {
			return nil
		}
		return processesBelow(pid)
	}
}

func processesBelow(pid int) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	children := map[int][]int{}
	for _, e := range entries {
		p, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if f := procStat(p); f != nil {
			parent, _ := strconv.Atoi(f[1])
			children[parent] = append(children[parent], p)
		}
	}
	tree := []int{pid}
	for i := 0; i < len(tree); i++ {
		tree = append(tree, children[tree[i]]...)
	}
	return tree
}

// treeSampler returns a function that says how many bytes the processes of tree read and wrote
// since the last call (files, pipes and sockets: rchar and wchar of /proc/<pid>/io). The programs
// need no option to report progress.
func treeSampler(tree func() []int) func() int64 {
	seen := map[int]int64{}
	return func() int64 {
		moved := int64(0)
		now := map[int]int64{}
		for _, p := range tree() {
			raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/io", p))
			if os.IsPermission(err) {
				return copyStep // cannot tell: never stop a copy for that, copyMax still holds
			}
			total := int64(0)
			for _, line := range strings.Split(string(raw), "\n") {
				if name, value, ok := strings.Cut(line, ": "); ok && (name == "rchar" || name == "wchar") {
					n, _ := strconv.ParseInt(value, 10, 64)
					total += n
				}
			}
			now[p] = total
			if before := seen[p]; total >= before {
				moved += total - before
			} else { // the number was given to a new process
				moved += total
			}
		}
		seen = now
		return moved
	}
}

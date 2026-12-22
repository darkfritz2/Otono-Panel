package main

// Job progress: the worker adds "_job": <job id> to the payload of the agent calls a job
// makes. Operations then add step lines and a percentage with jobStep and jobPercent, and
// the worker reads them with the "job.progress" operation every few seconds while its call
// runs, into the job's log in the panel database. Lines are curated: never a tool's raw
// output, which may hold passwords or file names of other accounts.

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

type jobProgress struct {
	progressLog
	percent int        // -1: unknown
	clock   *copyClock // of the call that runs, nil when it is not a long one
	sent    int        // lines already handed to the worker
	touched time.Time
}

var jobLogs = struct {
	sync.Mutex
	m map[int64]*jobProgress
}{m: map[int64]*jobProgress{}}

// jobOf returns the progress of the job that sent payload (created on first use), nil when
// the call is not a job's. dispatch calls it for every request.
func jobOf(payload map[string]any) *jobProgress {
	id := jobIDOf(payload)
	if id <= 0 {
		return nil
	}
	jobLogs.Lock()
	defer jobLogs.Unlock()
	j := jobLogs.m[id]
	if j == nil {
		j = &jobProgress{percent: -1}
		jobLogs.m[id] = j
	}
	j.touched = time.Now()
	j.Lock()
	j.percent = -1 // a new call of the job: the last call's percentage is over
	j.Unlock()
	// Finished jobs are forgotten after an hour; the worker has their lines by then.
	// One whose long call still runs stays: otonod waits only as long as it hears of activity.
	for k, v := range jobLogs.m {
		v.Lock()
		running := v.clock != nil
		v.Unlock()
		if !running && time.Since(v.touched) > time.Hour {
			delete(jobLogs.m, k)
		}
	}
	return j
}

func (j *jobProgress) setClock(c *copyClock) {
	j.Lock()
	j.clock = c
	j.Unlock()
}

// dropClock ends a long call. The clock of a later call of the same job stays: the earlier one may
// have run on after otonod gave it up.
func (j *jobProgress) dropClock(c *copyClock) {
	jobLogs.Lock()
	j.touched = time.Now()
	jobLogs.Unlock()
	j.Lock()
	if j.clock == c {
		j.clock = nil
	}
	j.Unlock()
}

func jobIDOf(payload map[string]any) int64 {
	v, ok := payload["_job"].(float64)
	if !ok || v < 1 || v > 1e15 || v != float64(int64(v)) {
		return 0
	}
	return int64(v)
}

// jobOfExisting is jobOf without creating or touching.
func jobOfExisting(payload map[string]any) *jobProgress {
	id := jobIDOf(payload)
	if id <= 0 {
		return nil
	}
	jobLogs.Lock()
	defer jobLogs.Unlock()
	return jobLogs.m[id]
}

// jobStep adds a line to the calling job's log (nothing when the call is not a job's).
func jobStep(payload map[string]any, format string, args ...any) {
	if j := jobOfExisting(payload); j != nil {
		if c, ok := payload[copyClockKey].(*copyClock); ok {
			c.show(nil) // the copy before this step is over
		}
		j.step(format, args...)
	}
}

// jobPercent sets the calling job's percentage (0-100).
func jobPercent(payload map[string]any, percent int) {
	if j := jobOfExisting(payload); j != nil {
		percent = max(0, min(100, percent))
		j.Lock()
		j.percent = percent
		j.Unlock()
	}
}

// jobProgressOp is "job.progress": {"job": id} returns the lines not handed out yet and the
// percentage. Each line is handed out once: the worker polls during each of a job's calls.
// It takes no lock a long operation holds. For a long operation "idle" says for how many seconds no
// data moved (otonod waits as long as data moves) and "status" names the copy with its bytes so far.
func jobProgressOp(payload map[string]any) (map[string]any, error) {
	id := int64(0)
	if v, ok := payload["job"].(float64); ok && v >= 1 && v <= 1e15 {
		id = int64(v)
	}
	if id == 0 {
		return nil, errors.New("invalid job")
	}
	jobLogs.Lock()
	j := jobLogs.m[id]
	jobLogs.Unlock()
	if j == nil {
		return map[string]any{"lines": []string{}, "percent": -1}, nil
	}
	j.Lock()
	defer j.Unlock()
	lines := []string{}
	if j.sent < len(j.lines) {
		lines = append(lines, j.lines[j.sent:]...)
		j.sent = len(j.lines)
	}
	out := map[string]any{"lines": lines, "percent": j.percent}
	if j.clock != nil {
		out["idle"], out["status"] = j.clock.idle().Seconds(), j.clock.status()
	}
	return out, nil
}

// humanBytes is a size for a progress line.
func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	default:
		return fmt.Sprintf("%d KB", n>>10)
	}
}

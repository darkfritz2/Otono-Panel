package main

import (
	"errors"
	"fmt"
	"os"
	"testing"
)

func TestLiftedQuota(t *testing.T) {
	var calls []string
	failure := errors.New("no quotas here")
	oldDir, oldApply := quotaLiftDir, applyDiskQuota
	defer func() { quotaLiftDir, applyDiskQuota = oldDir, oldApply }()
	quotaLiftDir = t.TempDir()
	applyDiskQuota = func(username, home string, diskMB, inodes int) (string, error) {
		calls = append(calls, fmt.Sprintf("%s %s %d %d", username, home, diskMB, inodes))
		return "", failure
	}
	want := func(step string, list ...string) {
		t.Helper()
		if fmt.Sprint(calls) != fmt.Sprint(list) {
			t.Errorf("%s: %q, want %q", step, calls, list)
		}
		calls = nil
	}
	if err := liftQuota("zzone", quotaLimits{"/home/zzone", 500, 9}); err != nil {
		t.Fatal(err)
	}
	want("lift", "zzone /home/zzone 0 0")
	// A package change during the restore: its limits count afterwards.
	_, _ = changeQuota("zzone", "/home/zzone", 800, 0)
	want("change while lifted")
	restoreQuota("zzone")
	want("put back, fails", "zzone /home/zzone 800 0")
	_, _ = changeQuota("zzone", "/home/zzone", 900, 0) // no restore runs: tried at once
	want("change after a failure", "zzone /home/zzone 900 0")
	// The timer leaves an account alone while its restore runs, and tries the others again.
	quotaLifted["zzone"] = true
	retryLiftedQuotas()
	want("retry during a restore")
	delete(quotaLifted, "zzone")
	retryLiftedQuotas()
	want("retry, still failing", "zzone /home/zzone 900 0")
	failure = nil
	retryLiftedQuotas()
	want("put back", "zzone /home/zzone 900 0")
	restoreLiftedQuotas() // the agent's next start: nothing left
	want("nothing left")
	restoreQuota("zzone")
	want("only once")
	if left, _ := os.ReadDir(quotaLiftDir); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	// Limits that still wait follow a renamed account and go with a removed one.
	failure = errors.New("no quotas here")
	if err := liftQuota("zzone", quotaLimits{"/home/zzone", 500, 9}); err != nil {
		t.Fatal(err)
	}
	restoreQuota("zzone")
	renameLiftedQuota("zzone", "zztwo", "/home/zztwo")
	calls = nil
	restoreLiftedQuotas()
	want("renamed", "zztwo /home/zztwo 500 9")
	forgetLiftedQuota("zztwo")
	restoreLiftedQuotas()
	want("removed")
	// A restore the account started sends no limits, and nothing of root's is touched.
	for _, payload := range []map[string]any{
		{"username": "zzone", "homeDir": "/home/zzone"},
		{"username": "root", "homeDir": "/root", "quota": map[string]any{"diskMb": 5.0}},
	} {
		ran := false
		_, _ = withoutQuota(payload, func() (map[string]any, error) { ran = true; return nil, nil })
		if !ran {
			t.Errorf("%v: the restore did not run", payload)
		}
		want("no lift")
	}
}

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPruneSiteLogs(t *testing.T) {
	dir, old := t.TempDir(), time.Now().AddDate(0, 0, -40)
	for name, age := range map[string]time.Time{"otono-a_test-access.log": old, "otono-a_test-access.log-20260101": old, "otono-a_test-error.log.1.gz": old,
		"otono-a_test-access.log-20261201": time.Now(), "otono-b_a_test-access.log-20260101": old} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, nil, 0600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chtimes(p, age, age)
	}
	if n := pruneSiteLogs(dir, "a.test", time.Now().AddDate(0, 0, -30)); n != 2 {
		t.Fatalf("removed %d, want the two old rotated logs", n)
	}
	for _, keep := range []string{"otono-a_test-access.log", "otono-a_test-access.log-20261201", "otono-b_a_test-access.log-20260101"} {
		if _, err := os.Stat(filepath.Join(dir, keep)); err != nil {
			t.Error(err)
		}
	}
}

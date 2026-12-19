package metricssched

import (
	"database/sql"
	"testing"
	"time"
)

func TestUsageSince(t *testing.T) {
	now := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	for last, want := range map[string]string{"": "2026-12-01", "2026-12-18": "2026-12-17", "2026-12-01": "2026-12-01", "2026-11-20": "2026-12-01"} {
		day, err := time.Parse("2006-01-02", last)
		if got := usageSince(now, sql.NullTime{Time: day, Valid: err == nil}); got != want {
			t.Errorf("last %q: got %s, want %s", last, got, want)
		}
	}
}

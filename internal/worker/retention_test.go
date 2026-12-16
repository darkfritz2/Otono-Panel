package worker

import (
	"testing"
	"time"
)

// Each account keeps its newest N per tier; other tiers and accounts do not count against it.
func TestRetentionExpired(t *testing.T) {
	items := []retentionItem{ // newest first per account
		{id: 9, accountID: 1, tier: "daily"},
		{id: 8, accountID: 1, tier: "monthly"},
		{id: 7, accountID: 1, tier: "daily"},
		{id: 6, accountID: 1, tier: "daily"},
		{id: 5, accountID: 1, tier: "monthly"},
		{id: 4, accountID: 1, tier: "weekly"},
		{id: 3, accountID: 1, tier: "odd"},
		{id: 2, accountID: 2, tier: "daily"},
		{id: 1, accountID: 2, tier: "daily"},
	}
	got := retentionExpired(items, map[string]int{"daily": 2, "weekly": 0, "monthly": 1}, time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))
	ids := []int64{}
	for _, it := range got {
		ids = append(ids, it.id)
	}
	want := []int64{6, 5} // daily #3 and monthly #2 of account 1; weekly 0 keeps all; "odd" is kept
	if len(ids) != len(want) || ids[0] != want[0] || ids[1] != want[1] {
		t.Fatalf("expired = %v, want %v", ids, want)
	}
}

// A terminated account's backups expire once their tier had N newer run days on the server.
func TestRetentionExpiredTerminated(t *testing.T) {
	d := func(day int) time.Time { return time.Date(2026, 12, day, 2, 0, 0, 0, time.UTC) }
	items := []retentionItem{
		{id: 20, accountID: 1, tier: "daily", created: d(5)},
		{id: 19, accountID: 1, tier: "daily", created: d(4)},
		{id: 18, accountID: 2, tier: "daily", created: d(4)}, // same run day as 19
		{id: 17, accountID: 1, tier: "daily", created: d(3)},
		{id: 10, username: "gone", tier: "daily", created: d(3)},  // 2 newer run days (4, 5)
		{id: 9, username: "gone", tier: "daily", created: d(2)},   // 3 newer run days
		{id: 8, username: "gone", tier: "monthly", created: d(1)}, // no monthly runs since
		{id: 7, username: "other", tier: "weekly", created: d(1)}, // weekly keeps all (0)
	}
	got := retentionExpired(items, map[string]int{"daily": 3, "weekly": 0, "monthly": 1}, d(5).Add(time.Hour))
	ids := []int64{}
	for _, it := range got {
		ids = append(ids, it.id)
	}
	if len(ids) != 1 || ids[0] != 9 {
		t.Fatalf("expired = %v, want [9]", ids)
	}
}

// No live account and no schedule: a terminated account's backups still expire by the
// calendar, limit periods after they were made.
func TestRetentionExpiredTerminatedCalendar(t *testing.T) {
	d := func(day int) time.Time { return time.Date(2026, 12, day, 2, 0, 0, 0, time.UTC) }
	items := []retentionItem{
		{id: 3, username: "gone", tier: "daily", created: d(5)},   // 2 days old: kept (3)
		{id: 2, username: "gone", tier: "daily", created: d(4)},   // 3 days old: expired
		{id: 1, username: "gone", tier: "weekly", created: d(1)},  // 6 days < 1 week: kept
		{id: 0, username: "gone", tier: "monthly", created: d(1)}, // keep 0: kept
	}
	got := retentionExpired(items, map[string]int{"daily": 3, "weekly": 1, "monthly": 0}, d(7))
	if len(got) != 1 || got[0].id != 2 {
		t.Fatalf("expired = %v, want [2]", got)
	}
}

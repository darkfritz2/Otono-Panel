package backupssched

import (
	"testing"
	"time"
)

func day(s string, hour int) time.Time {
	t, _ := time.ParseInLocation("2006-01-02", s, time.Local)
	return t.Add(time.Duration(hour) * time.Hour)
}

// 2026-12-01 is a Tuesday, 2026-12-06 a Sunday, 2026-12-15 a Tuesday.
func TestTierFor(t *testing.T) {
	all := Schedule{DailyOn: true, DailyDays: 127, WeeklyOn: true, WeeklyDay: 0, MonthlyOn: true, MonthlyDays: 3}
	weekdays := Schedule{DailyOn: true, DailyDays: 0b0111110} // Monday to Friday
	cases := []struct {
		s    Schedule
		date string
		want string
	}{
		{all, "2026-12-01", "monthly"}, // the 1st wins over daily
		{all, "2026-12-15", "monthly"},
		{all, "2026-12-06", "weekly"}, // Sunday wins over daily
		{all, "2026-12-02", "daily"},
		{Schedule{MonthlyOn: true, MonthlyDays: 1}, "2026-12-15", ""}, // only the 1st chosen
		{weekdays, "2026-12-06", ""},                                  // Sunday not chosen
		{weekdays, "2026-12-07", "daily"},                             // Monday
		{Schedule{}, "2026-12-01", ""},
	}
	for _, c := range cases {
		if got := c.s.TierFor(day(c.date, 3)); got != c.want {
			t.Errorf("%s: TierFor = %q, want %q", c.date, got, c.want)
		}
	}
}

func TestDue(t *testing.T) {
	s := Schedule{DailyOn: true, DailyDays: 127, RunHour: 2}
	if got := s.Due(day("2026-12-02", 1), ""); got != "" {
		t.Errorf("before the run hour: %q", got)
	}
	if got := s.Due(day("2026-12-02", 2), "2026-12-01"); got != "daily" {
		t.Errorf("at the run hour: %q", got)
	}
	if got := s.Due(day("2026-12-02", 23), "2026-12-02"); got != "" {
		t.Errorf("already ran today: %q", got)
	}
}

func TestLongestGap(t *testing.T) {
	for _, c := range []struct {
		s    Schedule
		want int
	}{
		{Schedule{DailyOn: true, DailyDays: 127}, 1},
		{Schedule{DailyOn: true, DailyDays: 0b0111110}, 3}, // Friday to Monday
		{Schedule{WeeklyOn: true, WeeklyDay: 3}, 7},
		{Schedule{MonthlyOn: true, MonthlyDays: 1}, 31},
		{Schedule{DailyOn: true}, 0}, // no day chosen
		{Schedule{}, 0},
	} {
		if got := c.s.LongestGap(day("2026-12-06", 0)); got != c.want {
			t.Errorf("%+v: %d days, want %d", c.s, got, c.want)
		}
	}
}

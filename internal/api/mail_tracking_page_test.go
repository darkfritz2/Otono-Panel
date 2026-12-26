package api

import (
	"net/http/httptest"
	"testing"
)

func TestTrackingPages(t *testing.T) {
	rows := make([]int, 250)
	for i := range rows {
		rows[i] = i
	}
	if p := trackingPage(rows, 3); len(p) != 50 || p[0] != 200 {
		t.Errorf("last page: %v", p)
	}
	if p := trackingPage(rows, 4); len(p) != 0 {
		t.Errorf("after the last page: %v", p)
	}
	for count, want := range map[int]int{0: 1, 100: 1, 101: 2, 1 << 20: trackingPages} {
		if got := trackingPagesOf(count); got != want {
			t.Errorf("%d rows: %d pages, want %d", count, got, want)
		}
	}
	for query, code := range map[string]int{"": 200, "page=0": 400, "page=101": 400, "page=x": 400, "from=yesterday": 400, "to=2026-12-24T00:00:00Z": 200} {
		w := httptest.NewRecorder()
		if _, _, ok := trackingQuestion(w, httptest.NewRequest("GET", "/?"+query, nil)); w.Code != code || ok != (code == 200) {
			t.Errorf("%q: %d %v", query, w.Code, ok)
		}
	}
	if !laterTime("2026-12-26T02:00:00+01:00", "2026-12-26T00:30:00Z") || laterTime("", "2026-12-26T00:30:00Z") || !laterTime("2026-12-26T00:30:00Z", "") {
		t.Error("times of servers in other time zones")
	}
}

package worker

import (
	"strings"
	"testing"
)

func TestShortNotes(t *testing.T) {
	notes := []string{"a\r\nb", strings.Repeat("é", 5000)}
	for range 500 {
		notes = append(notes, "x")
	}
	got := shortNotes(notes)
	if len(got) != 201 || got[0] != "a  b" || len([]rune(got[1])) != 301 || got[200] != "302 more" {
		t.Errorf("%d notes: %q ... %q", len(got), got[0], got[len(got)-1])
	}
}

func TestRestoredLater(t *testing.T) {
	panel := map[string]any{"dnsRecords": map[string]any{"a.test": []any{}}}
	for note, want := range map[string]bool{"dns a.test.zone": true, "dns b.test.zone": false, "certificate of a.test": false, "a.test": false} {
		if restoredLater(note, panel) != want {
			t.Errorf("%q: want %v", note, want)
		}
	}
	if restoredLater("dns a.test.zone", nil) {
		t.Error("a backup without panel records: the note must stay")
	}
}

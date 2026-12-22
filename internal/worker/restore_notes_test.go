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

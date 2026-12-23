package main

import (
	"errors"
	"fmt"
	"slices"
	"testing"
)

// Sites of a batch are loaded together once, also when some fail before that, and each gets its own
// answer. Only one of them runs at a time.
func TestOLSBatch(t *testing.T) {
	for _, early := range [][]int{{}, {0}, {2}, {0, 1}, {0, 1, 2}} {
		loads, running := 0, 0
		b := &olsBatch{apply: func(changes []olsChange) []error {
			loads++
			errs := make([]error, len(changes))
			for i, c := range changes {
				if c.site.Domain == "1" {
					errs[i] = errors.New("does not answer")
				}
			}
			return errs
		}}
		enter := func() {
			if running++; running != 1 {
				t.Error("two sites run at the same time")
			}
		}
		errs := b.run(3, func(i int) error {
			enter()
			defer func() { running-- }()
			if slices.Contains(early, i) {
				if i == 0 {
					panic("early")
				}
				return errors.New("early")
			}
			running--
			err := b.commit(olsChange{site: olsSite{Domain: fmt.Sprint(i)}})
			enter()
			return err
		})
		if want := min(1, 3-len(early)); loads != want {
			t.Errorf("early %v: %d reloads, want %d", early, loads, want)
		}
		for i, err := range errs {
			if wantErr := i == 1 || slices.Contains(early, i); (err != nil) != wantErr {
				t.Errorf("early %v: site %d: %v", early, i, err)
			}
		}
	}
}

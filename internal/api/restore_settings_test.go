package api

import (
	"fmt"
	"testing"
)

// However many reasons an edited archive makes up, only so many refusals are named.
func TestRefusalsAreCutOff(t *testing.T) {
	r := refusals{reasons: map[string]int{}}
	named := 0
	for i := 0; i < 400; i++ {
		for _, reason := range []string{"the feature is off", fmt.Sprintf("%d is not an address", i)} {
			if r.name(reason) {
				named++
			}
		}
	}
	if named != restoreRefusedMax || r.reasons["the feature is off"] != 400 || r.hidden != 400-(restoreRefusedMax-5) || len(r.reasons) > restoreRefusedMax {
		t.Errorf("%d named, %d hidden, %d reasons, %d of one", named, r.hidden, len(r.reasons), r.reasons["the feature is off"])
	}
}

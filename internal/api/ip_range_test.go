package api

import (
	"strings"
	"testing"
)

func TestExpandIPRange(t *testing.T) {
	got, err := expandIPRange("172.0.0.1-5")
	if err != nil || strings.Join(got, ",") != "172.0.0.1,172.0.0.2,172.0.0.3,172.0.0.4,172.0.0.5" {
		t.Fatalf("range: %v %v", got, err)
	}
	if got, _ := expandIPRange("10.0.0.7-8/24"); strings.Join(got, ",") != "10.0.0.7/24,10.0.0.8/24" {
		t.Fatalf("prefix: %v", got)
	}
	if got, _ := expandIPRange("2001:db8::10/64"); len(got) != 1 {
		t.Fatalf("single: %v", got)
	}
	for _, bad := range []string{"172.0.0.5-1", "172.0.0.1-256", "172.0.0.1-x", "1.2.3.4-5-6"} {
		if _, err := expandIPRange(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

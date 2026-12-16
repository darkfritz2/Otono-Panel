package main

import "testing"

func TestWatchdogDecide(t *testing.T) {
	cases := map[[2]string]string{
		{"active", "success"}:      "healthy",
		{"activating", "success"}:  "healthy",
		{"inactive", "success"}:    "stopped",
		{"inactive", "exit-code"}:  "restart",
		{"failed", "signal"}:       "restart",
		{"failed", "oom-kill"}:     "restart",
		{"inactive", ""}:           "stopped",
		{"maintenance", "success"}: "healthy",
	}
	for in, want := range cases {
		if got := watchdogDecide(in[0], in[1]); got != want {
			t.Errorf("%v: got %s, want %s", in, got, want)
		}
	}
}

func TestParseServiceShow(t *testing.T) {
	active, result := parseServiceShow("Result=oom-kill\nActiveState=failed\n")
	if active != "failed" || result != "oom-kill" {
		t.Fatalf("got %q %q", active, result)
	}
}

package main

import "testing"

func TestAllServicesEnv(t *testing.T) {
	for in, want := range map[string]string{
		"A=1\nOTONO_PANEL_ONLY=1\nB=2\n": "A=1\nB=2\nOTONO_PANEL_ONLY=0\n",
		"A=1\nOTONO_PANEL_ONLY=1":        "A=1\nOTONO_PANEL_ONLY=0\n",
		"A=1":                            "A=1\nOTONO_PANEL_ONLY=0\n",
		"A=1\nOTONO_PANEL_ONLY=0\n":      "A=1\nOTONO_PANEL_ONLY=0\n",
	} {
		if got := allServicesEnv(in); got != want {
			t.Errorf("allServicesEnv(%q) = %q, want %q", in, got, want)
		}
	}
}

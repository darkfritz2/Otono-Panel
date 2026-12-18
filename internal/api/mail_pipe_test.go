package api

import "testing"

func TestPipeScriptPathOK(t *testing.T) {
	for script, ok := range map[string]bool{
		"/home/acct/bin/run.sh":   true,
		"/home/acct/run.sh":       false,
		"/home/acct/bin/":         false,
		"/home/acct/bin/../x":     false,
		"/home/acct/bin/.x":       false,
		"/home/other/bin/x":       false,
		"/home/acct/bin/x y":      false,
		"/home/acct/bin/x\nalias": false,
		"/home/acct/bin/x;id":     false,
	} {
		if pipeScriptPathOK("acct", script) != ok {
			t.Errorf("%q: want %v", script, ok)
		}
	}
	if pipeScriptPathOK("", "/home//bin/x") {
		t.Error("empty user accepted")
	}
}

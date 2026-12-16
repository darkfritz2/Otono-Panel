package main

import "testing"

func TestRsyncDeletePath(t *testing.T) {
	ok := map[[2]string]string{
		{"u@h:/b/x/backup-1.tar.gz", "/b/x"}:  "/b/x/backup-1.tar.gz",
		{"h:/b/x/otono-panel-1.tar", "/b/x/"}: "/b/x/otono-panel-1.tar",
		{"h:bk/a.tar", "bk"}:                  "bk/a.tar",
	}
	for in, want := range ok {
		if got, err := rsyncDeletePath(in[0], in[1]); err != nil || got != want {
			t.Errorf("%v: %q %v, want %q", in, got, err, want)
		}
	}
	bad := [][2]string{
		{"h:/etc/passwd", "/b/x"},     // outside the folder
		{"h:/b/x/", "/b/x"},           // the folder itself
		{"h:/b/x/../y", "/b/x"},       // climbs out
		{"h:/b/x/a b", "/b/x"},        // remote shell would split it
		{"h:/b/x/a;rm -rf ~", "/b/x"}, // remote shell would run it
		{"h:/x/a", "/"},               // the remote root
		{"h:a", "."},                  // the remote home
	}
	for _, in := range bad {
		if got, err := rsyncDeletePath(in[0], in[1]); err == nil {
			t.Errorf("%v: accepted as %q", in, got)
		}
	}
}

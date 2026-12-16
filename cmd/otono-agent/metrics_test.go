package main

import "testing"

// io.stat sums every device's counters.
func TestParseIOStat(t *testing.T) {
	text := "252:0 rbytes=100 wbytes=20 rios=3 wios=2 dbytes=0 dios=0\n8:0 rbytes=1 wbytes=1 rios=1 wios=1 dbytes=0 dios=0\n"
	r, w, ios := parseIOStat(text)
	if r != 101 || w != 21 || ios != 7 {
		t.Fatalf("parseIOStat = %d %d %d, want 101 21 7", r, w, ios)
	}
	if r, w, ios := parseIOStat(""); r != 0 || w != 0 || ios != 0 {
		t.Fatal("empty io.stat must give zeros")
	}
}

// PHP workers count as entry processes; other programs do not.
func TestIsPHPWorker(t *testing.T) {
	for comm, want := range map[string]bool{"php-fpm": true, "php-fpm83": true, "lsphp": true, "lsphp83": true, "php": false, "httpd": false, "bash": false} {
		if isPHPWorker(comm) != want {
			t.Errorf("isPHPWorker(%q) != %v", comm, want)
		}
	}
}

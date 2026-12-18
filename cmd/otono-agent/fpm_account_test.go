package main

import "testing"

func TestFPMFilesReplaced(t *testing.T) {
	const addr = "7f0000000000-7f0000001000 r-xp 00000000 fd:04 123    "
	for _, c := range []struct {
		maps string
		want bool
	}{
		{"", false},
		{addr + "/usr/sbin/php-fpm\n" + addr + "/dev/zero (deleted)\n" + addr + "\n", false},
		{addr + "/usr/lib64/libssl.so.3 (deleted)\n", false},
		{addr + "/usr/sbin/php-fpm (deleted)\n", true},
		{addr + "/usr/sbin/php-fpm\n" + addr + "/opt/remi/php74/root/usr/lib64/php/modules/gd.so (deleted)\n", true},
	} {
		if got := fpmFilesReplaced(c.maps); got != c.want {
			t.Errorf("fpmFilesReplaced(%q) = %v, want %v", c.maps, got, c.want)
		}
	}
}

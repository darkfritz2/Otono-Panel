package main

import "testing"

func TestOSUpdateList(t *testing.T) {
	security := osSecurityList("ALSA-2026:98586             Important/Sec. NetworkManager-1:1.58.0-4.el10_3.x86_64\nALSA-2026:59380 Moderate/Sec.  attr-libs-2.6.0-1.el10_2.x86_64\n")
	list := osUpdateList("\nNetworkManager.x86_64                1:1.58.0-4.el10_3                 baseos          \naudit.x86_64  4.2.1-3.el10  baseos\nObsoleting Packages\nold.x86_64  1-1  base\n    older.x86_64 1-0 @base\n", security)
	if len(list) != 2 || list[0]["name"] != "NetworkManager" || list[0]["security"] != true || list[1]["security"] != false || list[1]["version"] != "4.2.1-3.el10" {
		t.Errorf("got %v", list)
	}
	if !security["attr-libs.x86_64"] {
		t.Errorf("name with a dash: %v", security)
	}
}

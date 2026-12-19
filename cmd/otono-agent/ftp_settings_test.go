package main

import (
	"strings"
	"testing"
)

func TestFTPSettings(t *testing.T) {
	conf := pureFTPConfig(map[string]string{"maxClients": "7"})
	if !strings.HasPrefix(conf, ftpConfigHeader+"\n") || !strings.Contains(conf, "\nMaxClientsNumber 7\n") || !strings.Contains(conf, "\nFortunesFile "+ftpBannerPath+"\n") {
		t.Errorf("config: %s", conf)
	}
	if !strings.Contains(conf, "\nTLS 2\n") || !strings.Contains(pureFTPConfig(map[string]string{"tls": "optional"}), "\nTLS 1\n") {
		t.Error("TLS mode")
	}
	for value, ok := range map[string]bool{"Welcome to ăîș 100%": true, "": false, "a\nPureDB /x": false, "a\x00": false, strings.Repeat("a", 256): false} {
		if ftpBannerRE.MatchString(value) != ok {
			t.Errorf("banner %q: want %v", value, ok)
		}
	}
	if ftpNumberRE.MatchString("5\nx") || ftpNumberRE.MatchString("-1") || !ftpNumberRE.MatchString("") {
		t.Error("number check")
	}
}

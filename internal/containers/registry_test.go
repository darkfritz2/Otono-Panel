package containers

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestRegistryHost(t *testing.T) {
	for text, want := range map[string]string{
		"registry.example.com": "registry.example.com", " Registry.Example.com:443 ": "registry.example.com", "docker.io": "docker.io",
		"registry.xn--p1ai": "registry.xn--p1ai",
		// Refused.
		"": "", "localhost": "", "localhost:443": "", "x.localhost": "", "db.internal": "", "nas.local": "", "registry": "",
		"10.0.0.5": "", "127.0.0.1:443": "", "0x7f.0.0.1": "", "0x7f.1": "", "2130706433": "", "[::1]": "", "::1": "",
		"registry.example.com:5000": "", "registry.example.com:80": "", "registry.example.com:443:443": "",
		"https://registry.example.com": "", "registry.example.com/path": "", "user@registry.example.com": "", "registry.example.com.": "",
		"a..example.com": "", "-a.example.com": "", "a_b.example.com": "", "registry.example.com\nx": "",
	} {
		got, err := RegistryHost(text)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("RegistryHost(%q) = %q, %v", text, got, err)
		}
	}
	for image, want := range map[string]string{
		"registry.example.com:443/a/b:1": "registry.example.com", "registry.example.com/a": "registry.example.com",
		"registry.example.com:5000/a": "", "10.0.0.5/a": "", "nginx": "",
	} {
		if got := LoginHost(image); got != want {
			t.Errorf("LoginHost(%q) = %q", image, got)
		}
	}
}

func TestCheckRegistryAddresses(t *testing.T) {
	old := lookupHost
	defer func() { lookupHost = old }()
	check := func(panel []string, own func(netip.Addr) bool, addrs ...string) error {
		lookupHost = func(context.Context, string) ([]netip.Addr, error) {
			list := []netip.Addr{}
			for _, a := range addrs {
				list = append(list, netip.MustParseAddr(a))
			}
			return list, nil
		}
		return CheckRegistryAddresses("registry.example.com", panel, own)
	}
	if err := check([]string{"203.0.113.9", "", "a name"}, nil, "93.184.216.34", "2606:2800:220:1::1"); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"127.0.0.1", "127.9.9.9", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "0.1.2.3",
		"224.0.0.1", "255.255.255.255", "::", "::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "fe80::1%eth0", "fd00::1", "ff02::1", "64:ff9b::a00:1", "2002:a00:1::"} {
		if check(nil, nil, "93.184.216.34", bad) == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if check([]string{"93.184.216.34"}, nil, "::ffff:93.184.216.34") == nil {
		t.Error("a server of the panel accepted")
	}
	if check(nil, func(a netip.Addr) bool { return a.String() == "93.184.216.34" }, "93.184.216.34") == nil {
		t.Error("the server itself accepted")
	}
	if check(nil, nil) == nil {
		t.Error("no address accepted")
	}
	lookupHost = func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no such host") }
	if CheckRegistryAddresses("registry.example.com", nil, nil) == nil {
		t.Error("a name without DNS accepted")
	}
}

func TestLogin(t *testing.T) {
	l := Login{Registry: "registry.example.com", Username: "robot$ci", Password: `p:a"s s`}
	if err := l.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]Login{
		"colon in the user": {l.Registry, "a:b", "x"}, "no user": {l.Registry, "", "x"}, "no password": {l.Registry, "a", ""},
		"line break": {l.Registry, "a", "x\ny"}, "host not in its stored form": {"Registry.example.com:443", "a", "x"}, "address": {"10.0.0.1", "a", "x"},
	} {
		if bad.Validate() == nil {
			t.Errorf("accepted: %s", name)
		}
	}
	// "robot$ci:p:a\"s s" in base64, under the name the image has.
	raw, err := l.AuthFile("registry.example.com:443/a/b:1")
	if err != nil || string(raw) != `{"auths":{"registry.example.com:443":{"auth":"cm9ib3QkY2k6cDphInMgcw=="}}}` {
		t.Error(string(raw), err)
	}
	for _, image := range []string{"docker.io/a/b:1", "registry.example.com.evil.test/a:1", "registry.example.com:5000/a:1", strings.Repeat("x", 9)} {
		if _, err := l.AuthFile(image); err == nil {
			t.Errorf("the login goes to %s", image)
		}
	}
}

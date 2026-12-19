package api

import "testing"

func TestMailCountryProblem(t *testing.T) {
	if p := mailCountryProblem([]string{"CN"}, []string{"RU"}, []string{"192.0.2.1", "2001:db8::/32"}); p != "" {
		t.Fatalf("valid settings refused: %s", p)
	}
	for name, p := range map[string]string{
		"lower case":   mailCountryProblem([]string{"cn"}, nil, nil),
		"injection":    mailCountryProblem([]string{"C\n"}, nil, nil),
		"both lists":   mailCountryProblem([]string{"CN"}, []string{"CN"}, nil),
		"no address":   mailCountryProblem(nil, nil, []string{"example.com"}),
		"link address": mailCountryProblem(nil, nil, []string{"fe80::1%eth0"}),
	} {
		if p == "" {
			t.Errorf("%s accepted", name)
		}
	}
}

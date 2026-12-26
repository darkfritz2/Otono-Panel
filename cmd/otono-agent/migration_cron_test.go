package main

import "testing"

func TestCronOwnShell(t *testing.T) {
	const jobs = "MAILTO=\"a@b.test\"\n*/5 * * * * wget -q https://a.test/wp-cron.php\n"
	for in, want := range map[string]string{
		"SHELL=\"/usr/local/cpanel/bin/jailshell\"\n" + jobs: jobs,
		"SHELL=/bin/sh\n" + jobs:                             "SHELL=/bin/sh\n" + jobs,
		"SHELL=\r\n" + jobs:                                  jobs,
		jobs + "* * * * * SHELL=/x true":                     jobs + "* * * * * SHELL=/x true",
	} {
		if got := cronOwnShell(in); got != want {
			t.Errorf("%q became %q", in, got)
		}
	}
}

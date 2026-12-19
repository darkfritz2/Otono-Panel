package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The child of TestUnknownArguments: otonod's main under another name or with other arguments. It
// gives up root first and gets no settings, so that a main that goes on by mistake reaches no database.
func init() {
	command, child := os.LookupEnv("OTONO_TEST_COMMAND")
	if !child {
		return
	}
	if os.Geteuid() == 0 && (syscall.Setgroups(nil) != nil || syscall.Setgid(65534) != nil || syscall.Setuid(65534) != nil) {
		os.Exit(99)
	}
	os.Args = strings.Fields(command)
	main()
	os.Exit(98)
}

func TestUnknownArguments(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"otonod --version", "otonod start", "/usr/local/bin/otono", "otono --help", "otono accounts", "otono api"} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, self)
		cmd.Env = []string{"OTONO_TEST_COMMAND=" + command, "OTONO_ADDR=127.0.0.1:0"}
		out, err := cmd.CombinedOutput()
		cancel()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(out), "usage: otono api") {
			t.Errorf("%q: %v %.300s", command, err, out)
		}
	}
}

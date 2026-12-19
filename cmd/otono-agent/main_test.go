package main

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// The child of TestUnknownArguments: the agent's main with other arguments. It gives up root first,
// so that a main that goes on by mistake ends at its first folder and is no second agent on the server.
func init() {
	args, child := os.LookupEnv("OTONO_TEST_AGENT_ARGS")
	if !child {
		return
	}
	if os.Geteuid() == 0 && (syscall.Setgroups(nil) != nil || syscall.Setgid(65534) != nil || syscall.Setuid(65534) != nil) {
		os.Exit(99)
	}
	os.Args = append([]string{"otono-agent"}, strings.Fields(args)...)
	main()
	os.Exit(98)
}

func TestUnknownArguments(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range []string{"--version", "--help", "start", "app-gate now", "backup-verify", "mail-pipe", "update-apply a b"} {
		cmd := exec.Command(self)
		cmd.Env = append(os.Environ(), "OTONO_TEST_AGENT_ARGS="+args, "OTONO_AGENT_SOCKET="+t.TempDir()+"/a.sock")
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(out), "usage: otono-agent") {
			t.Errorf("%q: %v %s", args, err, out)
		}
	}
}

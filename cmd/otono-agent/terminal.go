package main

// One-shot terminal commands: terminal.exec for an account, terminal.root for the
// administrator. The interactive terminals are in pty.go.

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"
)

// rootTerminalFlag turns the administrator's root terminals (terminal.root, pty.root) on.
// It is off by default. Two ways on: root over SSH creates it empty (on until removed), or
// the root-terminal.enable operation writes it with an expiry after checking a code against
// the secret only root can set up (root_terminal.go). A stolen panel session has no code.
// shortcut: other root-level operations (raw Apache config) remain; this removes only the
// direct shell. shortcut: the check runs when a shell opens; a shell already open when the
// marker expires or is removed keeps running until it closes (at most 8 hours).
var rootTerminalFlag = "/etc/otono/root-terminal"

// rootTerminalAllowed reports whether the marker is on and not expired.
func rootTerminalAllowed() error {
	if on, _ := rootTerminalMarker(time.Now()); on {
		return nil
	}
	return errors.New("the root terminal is turned off; turn it on under Admin, Terminal with the root terminal code, or on the server as root: install -m 600 /dev/null " + rootTerminalFlag)
}

// terminalExec runs one shell command as the account user and returns its output. A
// jailed account runs it inside its chroot; a disabled one is refused.
func terminalExec(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil {
		return nil, err
	}
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid account")
	}
	if err := panelUserHome(username, home); err != nil {
		return nil, err
	}
	account, err := user.Lookup(username)
	if err != nil {
		return nil, err
	}
	env := []string{"HOME=" + home, "USER=" + username, "LOGNAME=" + username, "TERM=dumb", "LANG=C.UTF-8", "PATH=/usr/local/bin:/usr/bin:/bin"}
	var run []string
	switch shellMode(username) {
	case "disabled":
		return nil, errors.New("shell access is disabled for this account")
	case "jailed":
		if err := jailShellEnsure(username, home); err != nil {
			return nil, err
		}
		// jailEnter: host mount namespace, own PID namespace and proc, chroot (see jailshell.go).
		// chroot changes to / ; never --skip-chdir (a working directory outside the jail escapes it).
		env = append(env, "TMPDIR=/tmp")
		run = append(jailEnter(username, account), "/bin/sh", "-c", `umask 022; cd "$HOME" || exit 1; `+str(payload, "command"))
	default:
		// A login shell (-l), so the account's profile sets PATH as over SSH.
		env = append(env, "TMPDIR="+filepath.Join(home, "tmp"))
		run = []string{"/usr/sbin/runuser", "-u", username, "--", "/bin/sh", "-lc", "umask 022; " + str(payload, "command")}
	}
	// In the account's slice, so the package's limits hold for the command and what it leaves behind.
	return runTerminal(payload, home, func(timeout time.Duration, out io.Writer) error {
		return scopeRun([]string{"--slice=user-" + account.Uid + ".slice"}, home, timeout, env, nil, out, out, run...)
	})
}

// terminalRoot: the administrator's Terminal. Runs as root in /root; the panel restricts
// it to administrator cookie sessions and audits every command.
func terminalRoot(payload map[string]any) (map[string]any, error) {
	if err := rootTerminalAllowed(); err != nil {
		return nil, err
	}
	return runTerminal(payload, "/root", func(timeout time.Duration, out io.Writer) error {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/bin/sh", "-lc", str(payload, "command"))
		cmd.Dir = "/root"
		cmd.Env = append(os.Environ(), "HOME=/root", "TERM=dumb")
		cmd.Stdout, cmd.Stderr = out, out
		cmd.WaitDelay = 5 * time.Second // a background child may hold the pipe
		err := cmd.Run()
		if ctx.Err() != nil {
			return errRunTimeout
		}
		return err
	})
}

// terminalOutputMax is how much of a command's output is kept.
const terminalOutputMax = 200000

// runTerminal checks the payload's command line and runs it with run. The timeout comes
// from the payload (1 to 120 seconds, default 30). Output past terminalOutputMax is dropped
// as it arrives: the command decides how much it prints, and this process runs the mail filter.
func runTerminal(payload map[string]any, dir string, run func(timeout time.Duration, out io.Writer) error) (map[string]any, error) {
	command := str(payload, "command")
	if command == "" || len(command) > 2000 || strings.ContainsAny(command, "\x00") {
		return nil, errors.New("invalid command")
	}
	timeout := time.Duration(intValue(payload, "timeoutSeconds", 30)) * time.Second
	if timeout < 1*time.Second || timeout > 120*time.Second {
		timeout = 30 * time.Second
	}
	out := &cappedBuffer{limit: terminalOutputMax + 1}
	err := run(timeout, out)
	output := out.String()
	if len(output) > terminalOutputMax {
		output = output[:terminalOutputMax] + "\n[output truncated]\n"
	}
	exit := 0
	var exitErr *exec.ExitError
	switch {
	case err == nil, errors.Is(err, exec.ErrWaitDelay): // ErrWaitDelay: it ended well and left a child running
	case errors.Is(err, errRunTimeout):
		exit = 124
		output += "command timed out\n"
	case errors.As(err, &exitErr):
		exit = exitErr.ExitCode()
	default:
		return nil, err
	}
	return map[string]any{"output": output, "exit": exit, "cwd": filepath.Base(dir)}, nil
}

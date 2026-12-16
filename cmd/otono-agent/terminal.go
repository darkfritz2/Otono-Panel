package main

// One-shot terminal commands: terminal.exec for an account, terminal.root for the
// administrator. The interactive terminals are in pty.go.

import (
	"bytes"
	"context"
	"errors"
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
	command := str(payload, "command")
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid account")
	}
	if err := panelUserHome(username, home); err != nil {
		return nil, err
	}
	switch shellMode(username) {
	case "disabled":
		return nil, errors.New("shell access is disabled for this account")
	case "jailed":
		if command == "" || len(command) > 2000 {
			return nil, errors.New("invalid command")
		}
		if err := jailShellEnsure(username, home); err != nil {
			return nil, err
		}
		account, err := user.Lookup(username)
		if err != nil {
			return nil, err
		}
		// jailEnter: host mount namespace, own PID namespace and proc, chroot (see jailshell.go).
		// chroot changes to / ; never --skip-chdir (a working directory outside the jail escapes it).
		return runTerminal(payload, home, []string{"HOME=" + home, "TERM=dumb", "TMPDIR=/tmp", "PATH=/usr/local/bin:/usr/bin:/bin"}, "/usr/bin/nsenter", append(jailEnter(username, account)[1:], "/bin/sh", "-c", `cd "$HOME" || exit 1; `+command)...)
	}
	// A login shell (-l), so the account's profile sets PATH as over SSH.
	return runTerminal(payload, home, []string{"HOME=" + home, "TERM=dumb", "TMPDIR=" + filepath.Join(home, "tmp")}, "runuser", "-u", username, "--", "/bin/sh", "-lc", command)
}

// terminalRoot: the administrator's Terminal. Runs as root in /root; the panel restricts
// it to administrator cookie sessions and audits every command.
func terminalRoot(payload map[string]any) (map[string]any, error) {
	if err := rootTerminalAllowed(); err != nil {
		return nil, err
	}
	return runTerminal(payload, "/root", []string{"HOME=/root", "TERM=dumb"}, "/bin/sh", "-lc", str(payload, "command"))
}

// runTerminal runs name with args; the last argument is the user's command line. The
// timeout comes from the payload (1 to 120 seconds, default 30). Output is cut at 200 kB.
func runTerminal(payload map[string]any, dir string, env []string, name string, args ...string) (map[string]any, error) {
	command := args[len(args)-1]
	if command == "" || len(command) > 2000 || strings.ContainsAny(command, "\x00") {
		return nil, errors.New("invalid command")
	}
	timeout := time.Duration(intValue(payload, "timeoutSeconds", 30)) * time.Second
	if timeout < 1*time.Second || timeout > 120*time.Second {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exit := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exit = exitErr.ExitCode()
		} else if ctx.Err() == context.DeadlineExceeded {
			exit = 124
			stderr.WriteString("command timed out\n")
		} else {
			return nil, err
		}
	}
	output := stdout.String()
	if stderr.Len() > 0 {
		output += stderr.String()
	}
	if len(output) > 200000 {
		output = output[:200000] + "\n[output truncated]\n"
	}
	return map[string]any{"output": output, "exit": exit, "cwd": filepath.Base(dir)}, nil
}

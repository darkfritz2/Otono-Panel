package main

// Interactive root shell for the administrator Terminal page. The control plane opens it with
// op "pty.root" ({cols, rows}). After the agent's OK line the connection is the session:
//   agent to panel: raw terminal output;
//   panel to agent: frames of 1 type byte + 2-byte big-endian length + body,
//   'd' = input bytes, 'r' = resize (2-byte cols, 2-byte rows).
// Closing the connection hangs up the shell's process group.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	ptyMaxRoot     = 8  // administrator terminals
	ptyMaxAccounts = 64 // account terminals, all accounts together
	ptyMaxPerUser  = 2  // account terminals per account
)

var (
	ptyRoot    atomic.Int32
	ptyUsersMu sync.Mutex
	ptyUsers   = map[string]int{}
	ptyUserSum int
)

// ptyTake reserves a terminal slot; the returned func frees it.
func ptyTake(owner string) (func(), error) {
	if owner == "root" {
		if ptyRoot.Add(1) > ptyMaxRoot {
			ptyRoot.Add(-1)
			return nil, errors.New("too many open terminals")
		}
		return func() { ptyRoot.Add(-1) }, nil
	}
	ptyUsersMu.Lock()
	defer ptyUsersMu.Unlock()
	if ptyUsers[owner] >= ptyMaxPerUser {
		return nil, fmt.Errorf("at most %d terminals per account; close one first", ptyMaxPerUser)
	}
	if ptyUserSum >= ptyMaxAccounts {
		return nil, errors.New("too many open terminals on this server")
	}
	ptyUsers[owner]++
	ptyUserSum++
	return func() {
		ptyUsersMu.Lock()
		ptyUsers[owner]--
		ptyUserSum--
		if ptyUsers[owner] <= 0 {
			delete(ptyUsers, owner)
		}
		ptyUsersMu.Unlock()
	}, nil
}

// ptyControl runs an ioctl without File.Fd(), which would switch the master to blocking mode
// and stop Close from waking a pending Read.
func ptyControl(f *os.File, fn func(fd int) error) error {
	raw, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var inner error
	if err := raw.Control(func(fd uintptr) { inner = fn(int(fd)) }); err != nil {
		return err
	}
	return inner
}

// ptyOpen opens a new pseudo terminal and returns its master and slave ends.
func ptyOpen() (*os.File, *os.File, error) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, err
	}
	var n uint32
	err = ptyControl(master, func(fd int) error {
		if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
			return err
		}
		v, err := unix.IoctlGetUint32(fd, unix.TIOCGPTN)
		n = v
		return err
	})
	if err != nil {
		master.Close()
		return nil, nil, err
	}
	slave, err := os.OpenFile("/dev/pts/"+strconv.Itoa(int(n)), os.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
	if err != nil {
		master.Close()
		return nil, nil, err
	}
	return master, slave, nil
}

// ptyResize sets the terminal size, clamped to 20-500 columns and 5-200 rows.
func ptyResize(master *os.File, cols, rows int) {
	cols = min(max(cols, 20), 500)
	rows = min(max(rows, 5), 200)
	_ = ptyControl(master, func(fd int) error {
		return unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Col: uint16(cols), Row: uint16(rows)})
	})
}

// ptyShell is the program a terminal runs, and the systemd scope that holds it (account shells).
type ptyShell struct {
	owner, dir, scope string
	args, env         []string
}

// The agent's umask is 0077; a shell for people gets the usual 022.
const ptyLogin = `umask 022; cd "$HOME" 2>/dev/null; exec /bin/bash -l`

// A coloured prompt: user@host in red for root, green for an account, the folder in blue.
// /etc/bashrc keeps a PS1 from the environment (it only replaces bash's default); an
// account's own ~/.bashrc may still set its own. ls and grep colours come from
// /etc/profile.d (copied into the jail as well).
const (
	ptyRootPS1 = `PS1=\[\e[1;31m\]\u@\h\[\e[0m\]:\[\e[1;34m\]\w\[\e[0m\]\$ `
	ptyUserPS1 = `PS1=\[\e[1;32m\]\u@\h\[\e[0m\]:\[\e[1;34m\]\w\[\e[0m\]\$ `
)

// ptyRootShell is the administrator's login shell.
func ptyRootShell() ptyShell {
	return ptyShell{owner: "root", dir: "/root", args: []string{"/bin/bash", "-c", ptyLogin},
		env: []string{"HOME=/root", "USER=root", "LOGNAME=root", "SHELL=/bin/bash", "TERM=xterm-256color", "LANG=C.UTF-8", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", ptyRootPS1}}
}

// ptyUserShell: pty.user {username, homeDir}. Jailed accounts get the chroot, disabled ones nothing.
func ptyUserShell(payload map[string]any) (ptyShell, error) {
	username := str(payload, "username")
	if !usernameRE.MatchString(username) {
		return ptyShell{}, errors.New("invalid account")
	}
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil {
		return ptyShell{}, err
	}
	if err := panelUserHome(username, home); err != nil {
		return ptyShell{}, err
	}
	account, err := user.Lookup(username)
	if err != nil {
		return ptyShell{}, err
	}
	suffix, err := randomSecret()
	if err != nil {
		return ptyShell{}, err
	}
	scope := "otono-term-" + suffix[:12] + ".scope"
	run := []string{"systemd-run", "--scope", "--quiet", "--collect", "--unit=" + scope, "--slice=user-" + account.Uid + ".slice", "--"}
	switch shellMode(username) {
	case "disabled":
		return ptyShell{}, errors.New("shell access is disabled for this account")
	case "jailed":
		if err := jailShellEnsure(username, home); err != nil {
			return ptyShell{}, fmt.Errorf("jail: %w", err)
		}
		// jailEnter: the jail's mounts live in the host namespace; the agent's own (PrivateTmp) copy is stale.
		run = append(append(run, jailEnter(username, account)...), "/bin/bash", "-c", ptyLogin)
	default:
		run = append(run, "/usr/sbin/runuser", "-u", username, "--", "/bin/bash", "-c", ptyLogin)
	}
	return ptyShell{owner: username, dir: home, scope: scope, args: run,
		env: []string{"HOME=" + home, "USER=" + username, "LOGNAME=" + username, "SHELL=/bin/bash", "TERM=xterm-256color", "LANG=C.UTF-8", "PATH=/usr/local/bin:/usr/bin:/bin", ptyUserPS1}}, nil
}

// ptyServe runs one interactive terminal on conn until the panel closes it or the shell
// exits, then kills what the shell left behind.
func ptyServe(conn net.Conn, op string, payload map[string]any) {
	sh := ptyRootShell()
	if op == "pty.user" {
		var err error
		if sh, err = ptyUserShell(payload); err != nil {
			write(conn, response{Error: err.Error()})
			return
		}
	} else if err := rootTerminalAllowed(); err != nil {
		write(conn, response{Error: err.Error()})
		return
	}
	release, err := ptyTake(sh.owner)
	if err != nil {
		write(conn, response{Error: err.Error()})
		return
	}
	defer release()
	master, slave, err := ptyOpen()
	if err != nil {
		write(conn, response{Error: "open terminal: " + err.Error()})
		return
	}
	defer master.Close()
	ptyResize(master, intValue(payload, "cols", 80), intValue(payload, "rows", 24))
	cmd := exec.Command(sh.args[0], sh.args[1:]...)
	cmd.Dir = sh.dir
	cmd.Env = sh.env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	err = cmd.Start()
	slave.Close()
	if err != nil {
		write(conn, response{Error: "start shell: " + err.Error()})
		return
	}
	pid := cmd.Process.Pid
	write(conn, response{OK: true, Result: map[string]any{"pid": pid}})
	_ = conn.SetDeadline(time.Time{}) // the control plane enforces idle and session limits

	go func() { _, _ = io.Copy(conn, master); conn.Close() }() // ends when the shell exits
	if err := ptyInput(bufio.NewReader(conn), master); err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		log.Printf("terminal: %v", err)
	}
	_ = syscall.Kill(-pid, syscall.SIGHUP)
	// Background jobs leave the process group but stay in the account's scope.
	if sh.scope != "" {
		_ = exec.Command("systemctl", "kill", "--signal=SIGHUP", sh.scope).Run()
	}
	kill := time.AfterFunc(5*time.Second, func() {
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		if sh.scope != "" {
			_ = exec.Command("systemctl", "kill", "--signal=SIGKILL", sh.scope).Run()
		}
	})
	_ = cmd.Wait()
	if sh.scope != "" {
		// The shell is gone; whatever it left in the scope goes too.
		kill.Stop()
		time.Sleep(2 * time.Second)
		_ = exec.Command("systemctl", "kill", "--signal=SIGKILL", sh.scope).Run()
		return
	}
	kill.Stop()
}

// ptyInput reads frames from the panel and applies them: input bytes or a resize.
func ptyInput(r *bufio.Reader, master *os.File) error {
	head := make([]byte, 3)
	for {
		if _, err := io.ReadFull(r, head); err != nil {
			return err
		}
		body := make([]byte, binary.BigEndian.Uint16(head[1:]))
		if _, err := io.ReadFull(r, body); err != nil {
			return err
		}
		switch head[0] {
		case 'd':
			if _, err := master.Write(body); err != nil {
				return err
			}
		case 'r':
			if len(body) == 4 {
				ptyResize(master, int(binary.BigEndian.Uint16(body)), int(binary.BigEndian.Uint16(body[2:])))
			}
		default:
			return errors.New("bad terminal frame")
		}
	}
}

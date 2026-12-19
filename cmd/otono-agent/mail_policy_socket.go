package main

// The two Postfix policy ports (greylist.go) are loopback ports above 1024: any account's
// process could bind one while the agent restarts, and Postfix would then ask it whether to
// accept mail. systemd holds them instead (otono-agent-mail.socket) and hands them to each
// agent it starts, so they are never free. A Unix socket in Postfix's private folder does
// not work: SELinux refuses smtpd the connection to the agent.

import (
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

const (
	greylistAddr = "127.0.0.1:10023" // only for a main.cf of before greylistPolicy

	policySocketUnit = "/etc/systemd/system/otono-agent-mail.socket"
	policySocketText = `[Unit]
Description=Otono Panel mail policy ports, held while the agent restarts

[Socket]
ListenStream=` + greylistAddr + `
ListenStream=` + sendLimitAddr + `
Service=otono-agent.service

[Install]
WantedBy=sockets.target
`
	policyDropIn     = "/etc/systemd/system/otono-agent.service.d/mail-policy.conf"
	policyDropInText = "[Service]\nSockets=otono-agent-mail.socket\n"
)

// inheritedPolicy holds the listeners systemd passed, by address. Filled once, before the
// goroutines that read it start.
var inheritedPolicy = map[string]net.Listener{}

// inheritPolicySockets takes the sockets systemd passed (LISTEN_FDS, from descriptor 3). It
// runs before the agent starts any command: a child must inherit neither them nor the variables.
func inheritPolicySockets() {
	n, _ := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	mine := os.Getenv("LISTEN_PID") == strconv.Itoa(os.Getpid())
	for _, name := range []string{"LISTEN_FDS", "LISTEN_PID", "LISTEN_FDNAMES"} {
		_ = os.Unsetenv(name)
	}
	if mine {
		inheritedPolicy = adoptListeners(3, n)
	}
}

func adoptListeners(first, n int) map[string]net.Listener {
	out := map[string]net.Listener{}
	for fd := first; fd < first+n; fd++ {
		syscall.CloseOnExec(fd)
		f := os.NewFile(uintptr(fd), "systemd-socket")
		l, err := net.FileListener(f) // a duplicate: the original is closed below
		_ = f.Close()
		if err != nil {
			log.Printf("systemd socket %d: %v", fd, err)
			continue
		}
		out[l.Addr().String()] = l
	}
	return out
}

// policyListener returns systemd's listener for addr, or binds it. The port is retried until
// it is ours: a user who took it while the agent was down would otherwise keep it.
func policyListener(addr string) net.Listener {
	if l := inheritedPolicy[addr]; l != nil {
		return l
	}
	for {
		l, err := net.Listen("tcp", addr)
		if err == nil {
			return l
		}
		log.Printf("mail policy %s: %v (retrying)", addr, err)
		time.Sleep(10 * time.Second)
	}
}

// ensurePolicySocket installs the socket unit. systemd refuses to start a socket whose
// service runs, so it takes the ports over at the agent's next start. The wait keeps it out
// of a deploy's rollback: an older agent does not know the sockets and would leave Postfix
// waiting on them.
func ensurePolicySocket() {
	time.Sleep(5 * time.Minute)
	for updateApplying() { // its rollback can take longer, restoring the database
		time.Sleep(time.Minute)
	}
	changed := false
	for path, text := range map[string]string{policySocketUnit: policySocketText, policyDropIn: policyDropInText} {
		if old, err := os.ReadFile(path); err == nil && string(old) == text {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			log.Printf("mail policy socket: %v", err)
			return
		}
		if err := writeFileAtomic(path, []byte(text), 0644); err != nil {
			log.Printf("mail policy socket: %v", err)
			return
		}
		changed = true
	}
	if !changed {
		return
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", "otono-agent-mail.socket"}} {
		if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
			log.Printf("mail policy socket: systemctl %s: %s", args[0], lastLines(string(out), 2))
		}
	}
}

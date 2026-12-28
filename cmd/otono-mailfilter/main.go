package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// otono-mailfilter is the Postfix content filter shim. Postfix passes the
// envelope sender and recipient as arguments and the message on stdin; the
// privileged agent makes the hold/challenge/deliver decision.
//
// Exit codes are read by pipe(8): 75 (EX_TEMPFAIL) keeps the message queued and
// retries; anything else bounces it to the sender. Only a refusal about the message
// itself is permanent: the agent being down or slow, or delivery failing, is not.
const exTempFail = 75

// permanent lists the agent error texts that mean the message itself is refused.
var permanent = []string{"invalid envelope", "invalid message encoding", "unknown verification token", "verification sender mismatch", "invalid held message", "MailScanner rejected",
	"the limit of mailing lists", "posts per hour",
	// Postfix's own answer to the agent: the recipient does not exist on this server. Only mail
	// from a program here gets this far, smtpd refuses the rest at RCPT.
	`"error":"reinject: 550 5.1.1 `}

// filterAction is what the agent did with the message: delivered, challenged, held-spam.
func filterAction(line string) string {
	if m := actionRE.FindStringSubmatch(line); m != nil {
		return m[1]
	}
	return "done"
}

var actionRE = regexp.MustCompile(`"action":"([a-z-]{1,40})"`)

// isPermanent: the agent's answer says that the message itself is refused.
func isPermanent(line string) bool {
	for _, p := range permanent {
		if strings.Contains(line, p) {
			return true
		}
	}
	return false
}

// fail prints the reason (Postfix logs it) and exits with code.
func fail(code int, args ...any) {
	fmt.Fprintln(os.Stderr, args...)
	os.Exit(code)
}

func main() {
	sender := "postmaster@localhost"
	recipient := ""
	if len(os.Args) > 1 {
		sender = os.Args[1]
	}
	if len(os.Args) > 2 {
		recipient = os.Args[2]
	}
	// client=, helo=, rdns=, sasl=, queue=, port=: the client facts Postfix itself knows (master.cf), so the
	// agent does not read them from a Received header a sender could shape.
	client := map[string]any{}
	for _, arg := range os.Args[min(3, len(os.Args)):] {
		if key, value, ok := strings.Cut(arg, "="); ok {
			switch key {
			case "client":
				client["address"] = value
			case "helo":
				client["helo"] = value
			case "rdns":
				client["hostname"] = value
			case "sasl":
				client["sasl"] = value
			case "queue":
				client["queue"] = value
			case "port":
				client["port"] = value
			}
		}
	}
	// Over 25 MiB is refused, never cut: a shortened message would pass as delivered.
	message, err := io.ReadAll(io.LimitReader(os.Stdin, 25<<20+1))
	if err != nil {
		fail(exTempFail, err)
	}
	if len(message) > 25<<20 {
		fail(1, "message larger than 25 MB")
	}
	target := os.Getenv("OTONO_FILTER_ADDR")
	if target == "" {
		target = "127.0.0.1:10024"
	}
	conn, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		fail(exTempFail, "agent:", err)
	}
	defer conn.Close()
	// While the agent restarts, any local user could listen on its port and read or drop the
	// mail: hand it over only to a listener root owns.
	if owner, ok := tcpServerUID(conn); !ok || owner != 0 {
		fail(exTempFail, "agent: the filter port is not served by root")
	}
	_ = conn.SetDeadline(time.Now().Add(120 * time.Second))
	// base64: the raw bytes, also 8-bit text that is not UTF-8 (a JSON string would mangle it).
	request, _ := json.Marshal(map[string]any{"op": "mail.filter", "payload": map[string]any{
		"sender": sender, "recipient": recipient, "messageB64": base64.StdEncoding.EncodeToString(message), "client": client,
	}})
	if _, err := conn.Write(append(request, '\n')); err != nil {
		fail(exTempFail, "agent:", err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		fail(exTempFail, "agent:", err)
	}
	// The answer is matched as text, not parsed as JSON.
	if strings.Contains(line, `"ok":true`) {
		// Postfix adds it to its log line: delivery tracking then knows a delivered mail from a kept one.
		fmt.Println(filterAction(line))
		return
	}
	if isPermanent(line) {
		fail(1, strings.TrimSpace(line))
	}
	fail(exTempFail, strings.TrimSpace(line))
}

// tcpServerUID returns the owner of the agent's port as seen in /proc/net/tcp. Both the
// LISTEN socket on that address and the server end of this connection must be found: a
// connection still waiting in a listener's accept queue has no owner yet and shows uid 0,
// so the server end alone would let a user who listens but never accepts pass as root.
// The listening socket always shows its real owner, and only root's may count.
func tcpServerUID(conn net.Conn) (uint32, bool) {
	remote, ok1 := conn.RemoteAddr().(*net.TCPAddr)
	local, ok2 := conn.LocalAddr().(*net.TCPAddr)
	if !ok1 || !ok2 || remote.IP.To4() == nil || local.IP.To4() == nil {
		return 0, false
	}
	hexAddr := func(a *net.TCPAddr) string {
		ip := a.IP.To4()
		return fmt.Sprintf("%02X%02X%02X%02X:%04X", ip[3], ip[2], ip[1], ip[0], a.Port)
	}
	server, client := hexAddr(remote), hexAddr(local)
	raw, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return 0, false
	}
	return serverOwner(string(raw), server, client)
}

// serverOwner reads /proc/net/tcp text: the uid of the LISTEN socket on server (state 0A),
// once the connection's server end (server to client) is in the table too. A non-root
// listener anywhere on that address wins: it can never share a port root bound.
func serverOwner(table, server, client string) (uint32, bool) {
	listenUID, listen, conn := uint32(0), false, false
	for _, line := range strings.Split(table, "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != server {
			continue
		}
		n, err := strconv.ParseUint(f[7], 10, 32)
		if err != nil {
			continue
		}
		if f[2] == "00000000:0000" && f[3] == "0A" {
			if !listen || n != 0 {
				listenUID = uint32(n)
			}
			listen = true
		} else if f[2] == client {
			conn = true
		}
	}
	return listenUID, listen && conn
}

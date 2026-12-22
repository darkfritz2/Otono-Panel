package main

// Copy of a mailbox from another server over IMAP, with Dovecot's own sync (the imapc storage):
// folders, flags and dates are kept, nothing is deleted on either side, and a second run only
// fetches what is new. The agent makes the TLS connection and signs in itself, through a
// loopback port: the address is checked just before the connection (a name cannot lead to this
// server's private services), and the password never reaches a command line or a file.

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const mailImportMax = 6 * time.Hour

var mailImportBusy = struct {
	sync.Mutex
	m map[string]bool
}{m: map[string]bool{}}

// mailImport {email, host, username, password}: IMAP over TLS on port 993 only.
// shortcut: no STARTTLS or other port; add them when a provider without 993 turns up.
func mailImport(payload map[string]any) (map[string]any, error) {
	email, host := strings.ToLower(str(payload, "email")), strings.ToLower(str(payload, "host"))
	login, password := str(payload, "username"), str(payload, "password")
	if !domainRE.MatchString(host) || login == "" || password == "" || len(login)+len(password) > 1000 || strings.ContainsFunc(login+password, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return nil, errors.New("give a server name, a user name and a password")
	}
	uid, err := mailboxUID(email)
	if err != nil {
		return nil, err
	}
	// The sync does not stop at the mailbox's quota and the other server may send without end.
	var left atomic.Int64
	left.Store(50 << 30)
	if m := mailQuotaRE.FindStringSubmatch(mailUserLine(email)); m != nil {
		if mb, _ := strconv.ParseInt(m[1], 10, 64); mb > 0 {
			left.Store(mb<<20 + mb<<17 + 64<<20) // an eighth more: IMAP adds to each message
		}
	}
	mailImportBusy.Lock()
	busy := mailImportBusy.m[email]
	mailImportBusy.m[email] = true
	mailImportBusy.Unlock()
	if busy {
		return nil, errors.New("an import into this mailbox is running")
	}
	defer func() {
		mailImportBusy.Lock()
		delete(mailImportBusy.m, email)
		mailImportBusy.Unlock()
	}()
	// A wrong password or certificate is reported here, in plain words, before Dovecot starts.
	upstream := func() (*imapSession, error) { return imapLogin(host, login, password) }
	probe, err := upstream()
	if err != nil {
		return nil, err
	}
	probe.Close()

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			// Any local user can connect: only root and the mailbox's own user get the session.
			if peer, ok := tcpPeerUID(conn); !ok || (peer != 0 && peer != uid) {
				conn.Close()
				continue
			}
			go imapBridge(conn, upstream, &left)
		}
	}()
	before := mailboxMessages(email)
	out := &cappedBuffer{limit: 64 << 10}
	// The customer names the other server: one that sends just enough to look busy must not hold one of
	// the two import slots for days. The next run fetches only what is missing.
	ctx, cancel := context.WithTimeout(context.Background(), mailImportMax)
	defer cancel()
	cmd := exec.CommandContext(ctx, "doveadm", "-o", "imapc_host=127.0.0.1", "-o", "imapc_port="+strconv.Itoa(listener.Addr().(*net.TCPAddr).Port),
		"-o", "imapc_user=import", "-o", "imapc_password=x", "-o", "imapc_ssl=no", "-o", "imapc_features=rfc822.size fetch-headers",
		"sync", "-1", "-R", "-x", `\All`, "-u", email, "imapc:")
	cmd.Stdout, cmd.Stderr = out, out
	cmd.WaitDelay = 10 * time.Second
	err = runCopy(clockOf(payload), copyQuiet, cmd)
	result := map[string]any{"email": email, "imported": max(0, mailboxMessages(email)-before)}
	// 2: everything that could be copied was, but another sync changed something meanwhile.
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 2 {
		result["warning"] = "some changes were not copied: run the import again"
		return result, nil
	}
	if left.Load() <= 0 {
		return nil, fmt.Errorf("import stopped after %v new messages: the other mailbox is bigger than this one may be", result["imported"])
	}
	if ctx.Err() != nil {
		return nil, fmt.Errorf("import stopped after %d hours and %v new messages: run it again for the rest", int(mailImportMax.Hours()), result["imported"])
	}
	if err != nil {
		return nil, fmt.Errorf("import stopped after %v new messages: %s", result["imported"], lastLines(out.String()+"\n"+err.Error(), 2))
	}
	return result, nil
}

// mailboxUID checks that email is a mailbox of this server and returns the user its mail belongs to.
func mailboxUID(email string) (uint32, error) {
	raw, err := os.ReadFile(dovecotUsersFile)
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if name, _, _ := strings.Cut(line, ":"); name != email || email == "" {
			continue
		}
		if _, _, maildir, _, ok := mailUserFields(line); ok {
			info, err := os.Lstat(maildir)
			if err != nil {
				return 0, err
			}
			if st, ok := info.Sys().(*syscall.Stat_t); ok {
				return st.Uid, nil
			}
		}
	}
	return 0, errors.New("mailbox not found")
}

var mailQuotaRE = regexp.MustCompile(`userdb_quota_rule=\*:storage=(\d+)M`)

var messagesRE = regexp.MustCompile(`messages=(\d+)`)

func mailboxMessages(email string) int {
	out, _ := runFor(2*time.Minute, "doveadm", "mailbox", "status", "-u", email, "messages", "*")
	total := 0
	for _, m := range messagesRE.FindAllStringSubmatch(out, -1) {
		n, _ := strconv.Atoi(m[1])
		total += n
	}
	return total
}

type imapSession struct {
	net.Conn
	r *bufio.Reader
}

// imapLogin opens host:993 with a checked certificate and signs in.
func imapLogin(host, login, password string) (*imapSession, error) {
	dialer := &tls.Dialer{NetDialer: guardedDialer(20*time.Second, "993"), Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, "993"))
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", host, err)
	}
	s := &imapSession{conn, bufio.NewReaderSize(conn, 64<<10)}
	_ = conn.SetDeadline(time.Now().Add(time.Minute))
	greeting, err := imapLine(s.r)
	if err != nil || !strings.HasPrefix(strings.ToUpper(greeting), "* OK") {
		conn.Close()
		return nil, fmt.Errorf("%s did not answer like an IMAP server", host)
	}
	if _, err := fmt.Fprintf(conn, "otono1 LOGIN %s %s\r\n", imapQuote(login), imapQuote(password)); err != nil {
		conn.Close()
		return nil, err
	}
	for {
		line, err := imapLine(s.r)
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("sign in at %s: %w", host, err)
		}
		if answer, ok := strings.CutPrefix(line, "otono1 "); ok {
			if !strings.HasPrefix(strings.ToUpper(answer), "OK") {
				conn.Close()
				return nil, fmt.Errorf("%s refused the sign-in: %s", host, clean(answer, 200))
			}
			_ = conn.SetDeadline(time.Time{})
			return s, nil
		}
	}
}

func imapQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// imapLine reads one line of at most the reader's buffer.
func imapLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadSlice('\n')
	return strings.TrimRight(string(line), "\r\n"), err
}

// countedReader ends the copy when all connections together have used up left.
type countedReader struct {
	io.Reader
	left *atomic.Int64
}

func (c countedReader) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	if c.left.Add(-int64(n)) <= 0 {
		return 0, io.EOF
	}
	return n, err
}

// imapBridge plays the server to Dovecot until it has signed in (with nothing), then joins it
// to a session that is signed in at the other server.
func imapBridge(conn net.Conn, upstream func() (*imapSession, error), left *atomic.Int64) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Minute))
	r := bufio.NewReaderSize(conn, 8<<10)
	if _, err := io.WriteString(conn, "* OK [CAPABILITY IMAP4rev1] ready\r\n"); err != nil {
		return
	}
	for {
		line, err := imapLine(r)
		if err != nil {
			return
		}
		tag, command, _ := strings.Cut(line, " ")
		command, _, _ = strings.Cut(strings.ToUpper(command), " ")
		switch command {
		case "CAPABILITY":
			fmt.Fprintf(conn, "* CAPABILITY IMAP4rev1\r\n%s OK done\r\n", tag)
			continue
		case "LOGIN":
		default:
			fmt.Fprintf(conn, "%s BAD sign in first\r\n", tag)
			continue
		}
		session, err := upstream()
		if err != nil {
			log.Printf("mail import: %v", err)
			fmt.Fprintf(conn, "%s NO sign-in failed\r\n", tag)
			return
		}
		defer session.Close()
		fmt.Fprintf(conn, "%s OK signed in\r\n", tag)
		_ = conn.SetDeadline(time.Time{})
		go func() {
			_, _ = io.Copy(session, r)
			session.Close()
		}()
		_, _ = io.Copy(conn, countedReader{session.r, left})
		return
	}
}

// Package agent is the control plane's client for the node agent (otono-agent).
//
// A request is one JSON line {"op","payload"}; the answer is one JSON line
// {"ok","result","error"}. The local agent listens on a Unix socket, where the file
// permissions decide who may connect. Remote agents use mutual TLS 1.3.
package agent

import (
	"bufio"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// Client has no state: every call opens its own connection.
type Client struct {
	// Job, when set, is the job this client works for: every call carries it as "_job", and
	// while a call runs the agent's progress lines for it ("job.progress") go to Progress.
	Job      int64
	Progress func(lines []string, percent int)
	// Active, when set, hears every few seconds during a long operation how long ago its copies last
	// moved data, and which copy runs ("" when none counts its bytes).
	Active func(status string, idle time.Duration)
	// Patient lets a long operation run past LongOpIdle while its copies move data. Only for a job
	// that runs beside the job loop: one that runs on it holds up every other job.
	Patient bool
	// Waiting, when set, runs before a call, and what it returns after it: a job that shares the panel with
	// jobs of other servers lets them go on meanwhile (worker lanes).
	Waiting func() (done func())
}

// Credentials are the per-node mTLS material stored in the nodes table.
type Credentials struct {
	CACert, ClientCert, ClientKey string
	Fingerprint                   string // or two with a comma: the old and the new one while a certificate is renewed
}

// credentialResolver is set once at start-up, before the first call. Empty Credentials mean
// nothing is stored; an error fails the call, so a stored fingerprint is never skipped.
var credentialResolver func(endpoint string) (Credentials, error)

// SetCredentialResolver installs the control plane's per-node credential lookup.
func SetCredentialResolver(fn func(endpoint string) (Credentials, error)) { credentialResolver = fn }

// callGuard is asked before every call and stream: an error stops it before a connection is made.
// The control plane refuses a server that is held back here (store.HeldBack), so that no handler
// or job that looks a server up by its number can reach it by mistake.
var callGuard func(endpoint, op string) error

// SetCallGuard installs the guard, once at start-up, before the first call.
func SetCallGuard(fn func(endpoint, op string) error) { callGuard = fn }

func guarded(endpoint, op string) error {
	if callGuard == nil {
		return nil
	}
	return callGuard(endpoint, op)
}

// response is the agent's one-line answer.
type response struct {
	OK     bool           `json:"ok"`
	Result map[string]any `json:"result"`
	Error  string         `json:"error"`
}

// tlsAgentConfig builds the mutual-TLS settings for a remote agent. Per-node material
// from the resolver wins; without it the files under /etc/otono/agent-tls (or the
// OTONO_AGENT_* paths) are used. A stored fingerprint pins the agent's certificate
// on top of the CA check.
func tlsAgentConfig(serverName, endpoint string) (*tls.Config, error) {
	var creds Credentials
	var err error
	if credentialResolver != nil {
		if creds, err = credentialResolver(endpoint); err != nil {
			return nil, fmt.Errorf("agent credentials: %w", err)
		}
	}
	var cert tls.Certificate
	var caRaw []byte
	if creds.ClientCert != "" && creds.ClientKey != "" && creds.CACert != "" {
		cert, err = tls.X509KeyPair([]byte(creds.ClientCert), []byte(creds.ClientKey))
		if err != nil {
			return nil, err
		}
		caRaw = []byte(creds.CACert)
	} else {
		certPath := os.Getenv("OTONO_AGENT_CLIENT_CERT")
		if certPath == "" {
			certPath = "/etc/otono/agent-tls/client.crt"
		}
		keyPath := os.Getenv("OTONO_AGENT_CLIENT_KEY")
		if keyPath == "" {
			keyPath = "/etc/otono/agent-tls/client.key"
		}
		caPath := os.Getenv("OTONO_AGENT_CA")
		if caPath == "" {
			caPath = "/etc/otono/agent-tls/ca.crt"
		}
		cert, err = tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, err
		}
		caRaw, err = os.ReadFile(caPath)
		if err != nil {
			return nil, err
		}
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caRaw) {
		return nil, fmt.Errorf("invalid agent CA")
	}
	config := &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS13}
	if creds.Fingerprint != "" {
		config.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				return fmt.Errorf("agent presented no certificate")
			}
			sum := sha256.Sum256(state.PeerCertificates[0].Raw)
			actual := hex.EncodeToString(sum[:])
			for expected := range strings.SplitSeq(strings.ToLower(creds.Fingerprint), ",") {
				if subtle.ConstantTimeCompare([]byte(actual), []byte(strings.TrimPrefix(expected, "sha256:"))) == 1 {
					return nil
				}
			}
			return fmt.Errorf("agent certificate fingerprint mismatch")
		}
	}
	return config, nil
}

// Stream opens a long-lived op (pty.root). After the agent's OK line the connection is the
// stream; read it through the returned reader, which may already hold the first output bytes.
func (Client) Stream(endpoint, op string, payload map[string]any) (net.Conn, *bufio.Reader, error) {
	if err := guarded(endpoint, op); err != nil {
		return nil, nil, err
	}
	conn, err := dialAgent(endpoint)
	if err != nil {
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	request, _ := json.Marshal(map[string]any{"op": op, "payload": payload})
	if _, err := conn.Write(append(request, '\n')); err != nil {
		conn.Close()
		return nil, nil, err
	}
	reader := bufio.NewReader(conn)
	line, err := reader.ReadBytes('\n')
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	var result response
	if err := json.Unmarshal(line, &result); err != nil {
		conn.Close()
		return nil, nil, err
	}
	if !result.OK {
		conn.Close()
		return nil, nil, fmt.Errorf("%s", result.Error)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, reader, nil
}

// dialAgent connects to a tls:// or unix:// endpoint with a 5-second connect timeout.
func dialAgent(endpoint string) (net.Conn, error) {
	if strings.HasPrefix(endpoint, "tls://") {
		host := strings.TrimPrefix(endpoint, "tls://")
		serverName := host
		if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
			serverName = h
		}
		config, err := tlsAgentConfig(serverName, endpoint)
		if err != nil {
			return nil, err
		}
		return tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", host, config)
	}
	if strings.HasPrefix(endpoint, "unix://") {
		return net.DialTimeout("unix", strings.TrimPrefix(endpoint, "unix://"), 5*time.Second)
	}
	return nil, fmt.Errorf("unsupported agent endpoint %q", endpoint)
}

// longOps run past the usual 10 minutes: whole-account copies and package installs. A
// deadline shorter than the work made the job fail while the agent was still working, and a
// retry then ran the same copy twice.
var longOps = map[string]bool{
	"backup.create": true, "backup.home": true, "backup.home.restore": true, "backup.account.restore": true,
	"backup.restore": true, "backup.adopt": true, "backup.partial": true, "backup.archive": true, "backup.destination": true,
	"migration.inspect": true, "migration.restore": true, "migration.transfer": true, "account.move": true, "account.convert.copy": true, "account.convert.mail": true, "account.convert.mailsync": true, "account.convert.verify": true,
	"mail.home.move": true, "mail.import": true, "account.terminate.keephome": true, "malware.scan": true, "mail.scan": true, "web.stack": true, "php.stack": true, "redis.php": true,
	"container.deploy": true, "container.engine": true, "catalog.install": true, "wordpress.install": true, "wordpress.push": true, "mail.mailscanner": true, "mail.scanners": true, "panel.backup": true, "panel.backup.pack": true, "panel.restore": true,
	"database.move": true, "database.move.check": true, "database.move.clean": true, // as long as the copy takes, or the count of a large one
	"backup.prune": true, "backup.engine": true, // restic forget --prune, the restic install
	// Detections that walk whole homes, many databases or many sites (docs/DETECTIONS.md).
	"detect.files": true, "detect.wpverify": true, "detect.wphash": true, "detect.db": true, "detect.weblog": true, "detect.cloak": true,
	"panel.update": true, "node.update": true, // dnf, when a release needs a new package
	"server.hosting":         true, // dnf installs mail, DNS, FTP and phpMyAdmin
	"webmail.install":        true, // dnf and pip install Roundcube and Radicale
	"site.apply.many":        true, // up to ten sites, each with its folder rights and pools
	"mariadb.upgrade":        true, // every table is checked before anything changes
	"account.measure":        true, // du of a large home
	"malware.clamav.install": true, // packages and the first signatures
	"malware.signatures":     true, // three downloads and the trial, up to 5 minutes each
	"csf":                    true, // the install downloads and builds; a restart loads every list
	"fail2ban":               true, // dnf on the first use
	"phptrace.install":       true, // dnf plus an Excimer build from source (docs/MONI
}

// LongOp reports whether op is one of longOps (the agent keeps such a connection open as long).
func LongOp(op string) bool { return longOps[op] }

// LongOpIdle is how long a call of longOps waits without a sign of activity: from its start, and
// from the last data that its copies moved. The agent itself stops a copy that hangs sooner.
const LongOpIdle = 6 * time.Hour

// LongOpMax ends any call and any copy, also one that still trickles.
const LongOpMax = 7 * 24 * time.Hour

// callDeadline is how long one exchange may take: LongOpIdle for longOps, otherwise 10 minutes. Call
// moves the deadline of a long one while data moves.
func callDeadline(op string) time.Duration {
	if op == "job.progress" || op == "node.ping" || op == "panel.update.status" || op == "mail.tls" {
		// A progress read must never hold up the job's own call, and "does it answer" is
		// answered at once or not at all. mail.tls only reads files, also for a public page.
		return 10 * time.Second
	}
	if longOps[op] {
		return LongOpIdle
	}
	return 10 * time.Minute
}

// activeDeadline is the deadline of a long call that began at started and last moved data at active.
func activeDeadline(started, active time.Time) time.Time {
	deadline := active.Add(LongOpIdle)
	if last := started.Add(LongOpMax); deadline.After(last) {
		return last
	}
	return deadline
}

// Call sends one request and waits for its answer, within callDeadline(op): past it the
// call fails with a timeout while the agent may still be working.
// Call repeats dialAgent's connection code.
func (c Client) Call(endpoint, op string, payload map[string]any) (map[string]any, error) {
	if c.Waiting != nil {
		defer c.Waiting()()
	}
	if c.Job <= 0 || c.Progress == nil || op == "job.progress" {
		return call(endpoint, op, payload, nil)
	}
	withJob := make(map[string]any, len(payload)+1)
	for k, v := range payload {
		withJob[k] = v
	}
	withJob["_job"] = c.Job
	stop, stopped := make(chan struct{}), make(chan struct{})
	started := time.Now()
	var conn atomic.Pointer[net.Conn] // the call's own connection, once it is open
	go func() {
		defer close(stopped)
		ticked := false
		// The agent hands each line out once (agent jobs.go), so the several calls of one
		// job, a requeued job or a restarted otonod never copy a line twice.
		poll := func() bool {
			res, err := call(endpoint, "job.progress", map[string]any{"job": c.Job}, nil)
			if err != nil {
				// An agent without the operation (an older remote node) or a busy socket:
				// the job runs on, without detail.
				return !strings.Contains(err.Error(), "is not allowed")
			}
			lines := []string{}
			if raw, ok := res["lines"].([]any); ok {
				for _, l := range raw {
					if s, ok := l.(string); ok {
						lines = append(lines, s)
					}
				}
			}
			percent := -1
			if p, ok := res["percent"].(float64); ok {
				percent = int(p)
			}
			if len(lines) > 0 || percent >= 0 {
				c.Progress(lines, percent)
			}
			// An older agent sends no "idle": its calls end after LongOpIdle, as before.
			if seconds, ok := res["idle"].(float64); ok && longOps[op] {
				idle := time.Duration(seconds * float64(time.Second))
				if open := conn.Load(); open != nil && c.Patient {
					_ = (*open).SetDeadline(activeDeadline(started, time.Now().Add(-idle)))
				}
				if c.Active != nil {
					status, _ := res["status"].(string)
					c.Active(status, idle)
				}
			}
			return true
		}
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				// The lines written just before the call returned; a quick call that no
				// tick saw is spared the extra round trip.
				if ticked || time.Since(started) >= 2*time.Second {
					poll()
				}
				return
			case <-ticker.C:
				ticked = true
				if !poll() {
					<-stop
					return
				}
			}
		}
	}()
	result, err := call(endpoint, op, withJob, func(open net.Conn) { conn.Store(&open) })
	close(stop)
	<-stopped
	return result, err
}

// call is one request and its answer. opened, when set, gets the connection.
func call(endpoint, op string, payload map[string]any, opened func(net.Conn)) (map[string]any, error) {
	if err := guarded(endpoint, op); err != nil {
		return nil, err
	}
	var conn net.Conn
	var err error
	if strings.HasPrefix(endpoint, "tls://") {
		host := strings.TrimPrefix(endpoint, "tls://")
		serverName := host
		if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
			serverName = h
		}
		config, configErr := tlsAgentConfig(serverName, endpoint)
		if configErr != nil {
			return nil, configErr
		}
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		conn, err = tls.DialWithDialer(dialer, "tcp", host, config)
	} else if strings.HasPrefix(endpoint, "unix://") {
		path := strings.TrimPrefix(endpoint, "unix://")
		conn, err = net.DialTimeout("unix", path, 5*time.Second)
	} else {
		return nil, fmt.Errorf("unsupported agent endpoint %q", endpoint)
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(callDeadline(op)))
	if opened != nil {
		opened(conn)
	}
	request, _ := json.Marshal(map[string]any{"op": op, "payload": payload})
	if _, err := conn.Write(append(request, '\n')); err != nil {
		return nil, err
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return nil, err
	}
	var result response
	if err := json.Unmarshal(line, &result); err != nil {
		return nil, err
	}
	if !result.OK {
		return nil, fmt.Errorf("%s", result.Error)
	}
	return result.Result, nil
}

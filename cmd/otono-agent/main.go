package main

// The root agent. It listens on a Unix socket, reads one JSON request per connection
// and changes the server: Linux users, web server and PHP-FPM config, DNS zones, mail,
// FTP, certificates and backups. The control plane (otonod) calls it.
//
// This file holds the start-up code and the socket handling; dispatch.go lists the
// operations, and each topic has its own file (account.go, site_apply.go, ...).
// The rule for every operation: check the payload again here. The agent runs as root, so a value
// that reaches a command line or a config file should match a strict pattern first.

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"otonopanel/v3/internal/layout"
)

// request is one agent call: an operation name and its arguments.
type request struct {
	Op      string         `json:"op"`
	Payload map[string]any `json:"payload"`
}

// response is the single JSON line the agent sends back.
type response struct {
	OK     bool           `json:"ok"`
	Result map[string]any `json:"result,omitempty"`
	Error  string         `json:"error,omitempty"`
}

var (
	usernameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{2,31}$`)
	// reservedAccountNames are folders the panel keeps under /home (backups: archives the
	// administrator drops there for a restore), so no account may own them, and the web
	// server users (homeWebUsers), which closed homes let in: an account created under such
	// a name before its package is installed would get into every home.
	reservedAccountNames = map[string]bool{"backups": true, "nginx": true, "apache": true, "nobody": true, "lswrkr": true, "imunify360": true, "imunify": true}
	// Mail local part: dot-atom subset, no spaces or Postfix map metacharacters.
	// A mailbox name is also a folder name and a Dovecot login: no "+" (Postfix reads what follows as
	// an extension), no "%" (a Dovecot variable), no "-" or "." at either end.
	mailboxLocalRE = regexp.MustCompile(`^[a-z0-9_]+(-+[a-z0-9_]+)*(\.[a-z0-9_]+(-+[a-z0-9_]+)*)*$`)
	mailLocalRE    = regexp.MustCompile(`^[a-z0-9_%+-]+(\.[a-z0-9_%+-]+)*$`)
	domainRE       = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	// ftpVirtualRE matches extra FTP logins of the form login@domain.
	ftpVirtualRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}@[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
)

func main() {
	// The Web Disk service runs this binary as the account user, not as the agent.
	if len(os.Args) == 3 && os.Args[1] == "webdisk-serve" {
		webdiskServe(os.Args[2])
		return
	}
	// The malware scanner runs as the account user (malware_scan.go).
	if len(os.Args) == 2 && os.Args[1] == "malware-scan" {
		malwareScanChild()
		return
	}
	// A downloaded signature list is read and tried as nobody (malware_signatures.go).
	if len(os.Args) == 4 && os.Args[1] == "malware-signatures" {
		signaturesChild(os.Args[2], os.Args[3])
		return
	}
	// The gateway from Apache to the apps of accounts, as an unprivileged user (app_site.go).
	if len(os.Args) == 2 && os.Args[1] == "app-gate" {
		appGateServe()
		return
	}
	// Root over SSH: the secret for turning the root terminal on from the panel.
	if len(os.Args) == 2 && os.Args[1] == "root-terminal-setup" {
		rootTerminalSetup()
		return
	}
	// Root over SSH, before decrypting an archive that was off this server.
	if len(os.Args) == 3 && os.Args[1] == "backup-verify" {
		note, err := verifyBackupMAC(os.Args[2], backupKeyPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(note)
		return
	}
	// Root over SSH: checks and decrypts a copy from a destination.
	if len(os.Args) == 3 && os.Args[1] == "backup-open" {
		syscall.Umask(0077) // openssl writes the decrypted file, maybe in /tmp, before a chmod could close it
		out, err := openBackupCommand(os.Args[2], os.Stdin)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(out)
		return
	}
	// A panel update runs this binary as a separate unit (see selfupdate.go).
	if len(os.Args) == 6 && os.Args[1] == "update-apply" {
		updateApply(os.Args[2], os.Args[3], os.Args[4], os.Args[5])
		return
	}
	if len(os.Args) == 6 && os.Args[1] == "update-apply-node" {
		nodeUpdateApply(os.Args[2], os.Args[3], os.Args[4], os.Args[5])
		return
	}
	// The running agent asks the one of a new release what it brings (release_system.go).
	if len(os.Args) == 3 && os.Args[1] == "release-files" {
		if err := writeReleaseFiles(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	// A MariaDB upgrade, also in a unit of its own (mariadb_upgrade_run.go).
	if len(os.Args) == 2 && os.Args[1] == "mariadb-upgrade-apply" {
		mariadbUpgradeApply()
		return
	}
	// Every command is above. Anything else must not go on: a second agent takes the sockets of the
	// running one, and the panel and the mail filter with them.
	if len(os.Args) > 1 {
		fmt.Fprintln(os.Stderr, "otono-agent: unknown command or wrong number of arguments\n"+
			"usage: otono-agent root-terminal-setup | backup-verify <archive>\n"+
			"systemd starts the agent itself, without arguments: systemctl status otono-agent")
		os.Exit(2)
	}
	log.SetFlags(log.LstdFlags | log.LUTC)
	_ = os.Remove(nextAgent) // left by an update that was cut off
	inheritPolicySockets()   // before anything below runs a command
	if err := layout.Default().Ensure(); err != nil {
		log.Fatalf("create node config layout: %v", err)
	}
	secureZonesConf()
	secureAcmeUpdates()
	if _, err := os.Stat(dovecotUsersFile); err == nil {
		protectDovecotUsers() // servers set up by older builds have it 0644
	}
	if err := ensureTOTPKey(); err != nil {
		log.Printf("totp key: %v", err)
	}
	go catalogWatch() // zones of accounts that moved between other servers (dns_catalog_watch.go)
	if dnsOnly() {    // the rest of this function is about web, mail and databases
		go startAgentTLS()
		go csfWatch()
		go watchdogLoop()
		serveSocket()
		return
	}
	recoverMariadbUpgrade()
	dropCutFetches()      // backup_remote.go
	restoreLiftedQuotas() // a restore cut off half way (quota_lift.go)
	go func() {
		for range time.Tick(10 * time.Minute) {
			retryLiftedQuotas()
		}
	}()
	go settleMoves() // a move of a database to another server, the same (db_move.go)
	go undoRenames() // a database rename cut off by a crash (database_users.go)
	// The gateway runs this program too: after an update it must not stay on the old one.
	go func() { _, _ = runFor(time.Minute, "systemctl", "try-restart", appGateUnit) }()
	go panelBackupSchedule()
	go sweepMailModes()
	go upgradeFilterTransport() // Postfix's reload must not wait for the agent's own start
	// PHP-FPM: one master per account (fpm_account.go). The drop-in comes first, before
	// any site is applied; pools of older setups move over after the web stack recovery
	// below.
	ensureFPMRuntimeDirKept()
	go func() {
		for {
			olsLogFolder()
			dropOldFetches()
			time.Sleep(5 * time.Minute)
			refreshUpdatedFPMs()
		}
	}()
	greylists = newGreylistStore() // before both ports listen
	keepSendCounts()
	go greylistListen(greylists)
	go func() {
		upgradeGreylistEntry()
		upgradeLocalSenderPolicy()
	}()
	go upgradeBoxtrapperJunk()
	if len(suspendedMailDomains()) > 0 { // accounts suspended before this locked their calendars
		go func() {
			if err := radicaleSuspendSync(); err != nil {
				log.Printf("calendar logins of suspended accounts: %v", err)
			}
		}()
	}
	go sendLimitListen()
	go ensurePolicySocket()
	recoverMoves()
	removeRegistryAuths()
	stopCutCommands()
	go startAgentTLS()
	go securePanelFolder()
	if fileExists("/usr/sbin/httpd") {
		// Listen lines and server-wide hosts for the stack (a new server gets phpMyAdmin
		// and webmail before its first site), then the handler hardening.
		go func() {
			webStackMu.Lock()
			defer webStackMu.Unlock()
			if err := recoverWebStack(); err != nil {
				log.Printf("web stack: rollback of an unfinished switch: %v", err)
			}
			if err := ensureApache(); err != nil {
				log.Printf("web stack: %v", err)
				hardenWebHandlers()
			}
			if nginxFront() {
				if _, err := ensureNginxStack(); err != nil {
					log.Printf("web stack: %v", err)
				}
				if err := unbindNginxSites(); err != nil {
					log.Printf("web stack: %v", err)
				}
			}
			if olsInUse() || currentStack() == "lsws" {
				litespeedLimits()
			}
			if currentStack() == "openlitespeed" {
				if err := refreshOLSTools(); err != nil {
					log.Printf("web stack: %v", err)
				}
			}
			// Under the stack lock, after a switch's rollback: site changes wait meanwhile.
			migrateSharedPools()
		}()
	}
	go csfWatch()         // an unconfirmed CSF switch whose timer is gone goes back to firewalld
	go ipRemoveRecover()  // an address removal nobody confirmed and whose timer is gone is taken back
	go olsHtaccessWatch() // OpenLiteSpeed: a changed .htaccess is live within 10 s (ols_htaccess.go)
	go func() {           // jailed-shell mounts are lost on reboot, and each jail's /etc copy is refreshed (jailshell.go)
		jailShellRecover()
		for range time.Tick(time.Minute) {
			jailShellRecover()
		}
	}()
	go func() { // unused sign-in files of WordPress sites (wordpress_login.go)
		wpLoginHousekeeping()
		for range time.Tick(time.Minute) {
			wpLoginHousekeeping()
		}
	}()
	go func() { // phpMyAdmin sign-on users expire after two hours (pma_sso.go)
		for range time.Tick(time.Minute) {
			pmaSSOHousekeeping()
		}
	}()
	go func() { // mail filtering: retention and daily digests (mailscan.go); first run soon after start
		archiveRecount() // the size cap must hold from the first message
		time.Sleep(5 * time.Minute)
		for {
			mailScanHousekeeping()
			mailArchiveClean()
			time.Sleep(time.Hour)
		}
	}()
	go msReconcile()  // MailScanner's hold line follows its state (mailscanner.go)
	go watchdogLoop() // restarts crashed hosting services (watchdog.go)
	go func() {       // mail certificates by name (mail_tls.go): expiry and new mail domains
		for {
			hostCertRenew()
			if err := mailTLSSync(); err != nil {
				log.Printf("mail tls: %v", err)
			}
			webStackMu.RLock()                        // it may reload Apache: not during a stack switch
			if err := ensureMailSetup(); err != nil { // names the certificate's host
				log.Printf("mail program setup: %v", err)
			}
			webStackMu.RUnlock()
			if err := ftpTLSSync(); err != nil {
				log.Printf("ftp tls: %v", err)
			}
			time.Sleep(time.Hour)
		}
	}()
	go func() { // File Manager trash: entries older than the Tweak setting (file_manager.go)
		for {
			trashPurge()
			time.Sleep(time.Hour)
		}
	}()
	go func() { // waf_crs_update.go; again later: Apache may not run yet, or not serve the sites
		for {
			crsRefresh()
			time.Sleep(time.Hour)
		}
	}()
	go webLabelLoop()
	go func() { // Junk-folder training (mail_learn.go)
		for range time.Tick(30 * time.Second) {
			learnSpoolRun()
		}
	}()
	go func() { // delivery-test monitors (mail_monitor.go)
		for range time.Tick(5 * time.Minute) {
			monitorsDue()
		}
	}()
	go func() { // webmail sign-on secrets end on time (mail_sso.go)
		for range time.Tick(10 * time.Minute) {
			mailSSOPrune()
		}
	}()
	resticCleanStart()
	_ = os.MkdirAll("/var/spool/postfix/private", 0700)
	filterSocket := "/var/spool/postfix/private/otono-filter"
	_ = os.Remove(filterSocket)
	filterListener, err := net.Listen("unix", filterSocket)
	if err != nil {
		log.Fatalf("mail filter socket: %v", err)
	}
	_ = os.Chmod(filterSocket, 0666)
	go func() {
		for {
			conn, err := filterListener.Accept()
			if err != nil {
				time.Sleep(100 * time.Millisecond) // out of file descriptors: do not spin
				continue
			}
			go handleFilter(conn)
		}
	}()
	// The port is retried until it is ours: a user who took it while the agent was down
	// would otherwise keep it (the shim refuses a listener root does not own, so mail
	// waits in Postfix's queue meanwhile).
	go func() {
		filterTCP, err := net.Listen("tcp", "127.0.0.1:10024")
		for err != nil {
			log.Printf("mail filter tcp: %v (retrying)", err)
			time.Sleep(10 * time.Second)
			filterTCP, err = net.Listen("tcp", "127.0.0.1:10024")
		}
		{
			for {
				conn, err := filterTCP.Accept()
				if err != nil {
					time.Sleep(100 * time.Millisecond) // EMFILE and the like: do not spin
					continue
				}
				// Only the Postfix pipe (user otono) and root may hand mail to the filter: any
				// other local user could inject mail for any mailbox or flood the quarantine.
				if uid, ok := tcpPeerUID(conn); !ok || !filterClientUID(uid) {
					conn.Close()
					continue
				}
				go handleFilter(conn)
			}
		}
	}()
	serveSocket()
}

// serveSocket answers the panel on the Unix socket. It does not return.
func serveSocket() {
	socket := os.Getenv("OTONO_AGENT_SOCKET")
	if socket == "" {
		socket = "/run/otono/agent.sock"
	}
	hostname, _ := os.Hostname()
	_ = layout.Default().WriteNode(hostname, "control", "unix://"+socket)
	if err := os.MkdirAll(filepath.Dir(socket), 0750); err != nil {
		log.Fatal(err)
	}
	_ = os.Remove(socket)
	listener, err := net.Listen("unix", socket)
	if err != nil {
		log.Fatal(err)
	}
	_ = os.Chmod(socket, 0660)
	log.Printf("otono-agent listening on %s", socket)
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond) // out of file descriptors: do not spin
			continue
		}
		go handle(conn)
	}
}

// handleFilter serves the mail filter listeners: 127.0.0.1:10024 (the uid of each client is
// checked on accept) and a 0666 socket inside Postfix's 0700 private directory. They answer
// mail.filter and nothing else. The shim sends up to 25 MiB of mail as one JSON line; base64
// or escaping can double it. At most 32 messages are filtered at once.
var filterSlots = make(chan struct{}, 32)

// handleFilter serves one mail filter connection; see filterSlots above for the limits.
func handleFilter(conn net.Conn) {
	start := time.Now()
	filterSlots <- struct{}{}
	defer func() { <-filterSlots }()
	// The shim gives up after 120 s and Postfix retries: a request that waited this long for a
	// slot is dropped, or the retry would deliver (or hold) the message a second time.
	if time.Since(start) > 60*time.Second {
		conn.Close()
		return
	}
	serve(conn, map[string]bool{"mail.filter": true}, 64<<20)
}

var filterUIDs struct {
	once  sync.Once
	otono uint32
	ok    bool
}

// filterClientUID: only the user the Postfix pipe runs the shim as. Not root: the kernel
// reports uid 0 for a socket its owner already closed, so any user could pass as root.
func filterClientUID(uid uint32) bool {
	filterUIDs.once.Do(func() {
		if u, err := user.Lookup("otono"); err == nil {
			if n, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
				filterUIDs.otono, filterUIDs.ok = uint32(n), true
			}
		}
	})
	return filterUIDs.ok && uid == filterUIDs.otono
}

// tcpPeerUID finds the owner of the client end of a loopback IPv4 connection in /proc/net/tcp.
func tcpPeerUID(conn net.Conn) (uint32, bool) {
	remote, ok1 := conn.RemoteAddr().(*net.TCPAddr)
	local, ok2 := conn.LocalAddr().(*net.TCPAddr)
	if !ok1 || !ok2 || remote.IP.To4() == nil || local.IP.To4() == nil {
		return 0, false
	}
	hexAddr := func(a *net.TCPAddr) string {
		ip := a.IP.To4()
		return fmt.Sprintf("%02X%02X%02X%02X:%04X", ip[3], ip[2], ip[1], ip[0], a.Port)
	}
	client, server := hexAddr(remote), hexAddr(local)
	raw, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(raw), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) > 7 && f[1] == client && f[2] == server {
			n, err := strconv.ParseUint(f[7], 10, 32)
			// uid 0 on a connection that is not established (01) says nothing: the kernel
			// reports it for a socket its owner, whoever that was, has closed.
			return uint32(n), err == nil && (n != 0 || f[3] == "01")
		}
	}
	return 0, false
}

// handle serves one request on the main agent socket (2 MiB at most: a file chunk of
// fileChunkSize is a third longer in base64).
func handle(conn net.Conn) { serve(conn, nil, 2<<20) }

// serve answers one request; a non-nil allow limits the ops the listener accepts.
func serve(conn net.Conn, allow map[string]bool, maxLine int) {
	defer conn.Close()
	// A panic in one request must not take the agent (and every mail delivery) down.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("request panic: %v", r)
			write(conn, response{Error: "internal error"})
		}
	}()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Minute))
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 4096), maxLine)
	if !scanner.Scan() {
		return
	}
	var req request
	if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
		write(conn, response{Error: "invalid JSON"})
		return
	}
	if allow != nil && !allow[req.Op] {
		write(conn, response{Error: "operation not allowed on this socket"})
		return
	}
	if err := opDenied(denyOpsFile, req.Op); err != nil {
		log.Printf("refused: %v", err)
		write(conn, response{Error: err.Error()})
		return
	}
	if err := dnsOnlyDenied(req.Op); err != nil {
		write(conn, response{Error: err.Error()})
		return
	}
	// A terminal keeps the connection open as a stream (pty.go).
	if req.Op == "pty.root" || req.Op == "pty.user" {
		ptyServe(conn, req.Op, req.Payload)
		return
	}
	result, err := dispatch(req)
	if err != nil {
		write(conn, response{Error: err.Error()})
		return
	}
	write(conn, response{OK: true, Result: result})
}

// write sends value as one JSON line. A failed write is ignored: the client is gone.
func write(conn net.Conn, value response) {
	raw, _ := json.Marshal(value)
	// The operation may have run for days: the limit is for sending the answer.
	_ = conn.SetDeadline(time.Now().Add(10 * time.Minute))
	_, _ = conn.Write(append(raw, '\n'))
}

// str returns payload[key] as a trimmed string, or "" when it is missing or not a string.
func str(payload map[string]any, key string) string {
	value, _ := payload[key].(string)
	return strings.TrimSpace(value)
}

// withIOPriority runs fn on an OS thread of its own with a lower CPU and disk priority (Tweak
// settings: low = nice 10, best-effort I/O level 7; idle = nice 19, idle I/O class). The commands
// fn starts (cp, tar, mysqldump) inherit both. The thread is thrown away afterwards: a goroutine
// that ends while locked takes its thread with it, so no other work runs at the lower priority.
// shortcut: commands fn starts from other goroutines run at normal priority; none do today.
func withIOPriority(prio string, fn func() (map[string]any, error)) (map[string]any, error) {
	var ioprio uintptr
	nice := 0
	switch prio {
	case "low":
		ioprio, nice = 2<<13|7, 10
	case "idle":
		ioprio, nice = 3<<13, 19
	default:
		return fn()
	}
	type result struct {
		out map[string]any
		err error
	}
	done := make(chan result, 1)
	go func() {
		// serve's recover covers only its own goroutine: a panic here would end the agent.
		defer func() {
			if p := recover(); p != nil {
				done <- result{nil, fmt.Errorf("internal error: %v", p)}
			}
		}()
		runtime.LockOSThread() // never unlocked: see above
		if _, _, errno := unix.Syscall(unix.SYS_IOPRIO_SET, 1, 0, ioprio); errno != 0 {
			log.Printf("ioprio_set: %v", errno)
		} // IOPRIO_WHO_PROCESS, this thread
		if err := unix.Setpriority(unix.PRIO_PROCESS, 0, nice); err != nil {
			log.Printf("setpriority: %v", err)
		}
		out, err := fn()
		done <- result{out, err}
	}()
	r := <-done
	return r.out, r.err
}

// intValue returns payload[key] as an int (JSON number or numeric string), else fallback.
func intValue(payload map[string]any, key string, fallback int) int {
	switch value := payload[key].(type) {
	case float64:
		return int(value)
	case int:
		return value
	case string:
		if parsed, err := strconv.Atoi(value); err == nil {
			return parsed
		}
	}
	return fallback
}

// atoiSafe parses an int; -1 when value is not a number.
func atoiSafe(value string) int {
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return -1
	}
	return parsed
}

// ensureTOTPKey makes /etc/otono/totp.key (0640 root:otono) once: otonod encrypts the 2FA
// secrets with it and cannot write in /etc/otono itself. An existing key is never
// replaced: the stored secrets open only with it.
func ensureTOTPKey() error {
	const path = "/etc/otono/totp.key"
	if fi, err := os.Lstat(path); err == nil {
		// An empty file is what a crash mid-write leaves: no secret was ever sealed with it
		// (otonod refuses a key that is not 64 hex characters), so it may be made again.
		if !fi.Mode().IsRegular() || fi.Size() != 0 {
			return nil
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	group, err := user.LookupGroup("otono")
	if err != nil {
		return err
	}
	gid, _ := strconv.Atoi(group.Gid)
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	// Written to a temporary name, synced, then linked into place: the key is either whole
	// on disk or absent, never half written after a power loss, and link never replaces a
	// key that appeared meanwhile.
	tmp := path + ".new"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0640)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if _, err := f.WriteString(hex.EncodeToString(raw) + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Chown(0, gid); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0640); err != nil { // the agent's umask strips the group bit otonod needs
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Link(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

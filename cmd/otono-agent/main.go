package main

// The root agent. It listens on a Unix socket, reads one JSON request per connection
// and changes the server: Linux users, web server and PHP-FPM config, DNS zones, mail,
// FTP, certificates and backups. The control plane (otonod) calls it.
//
// This file holds the start-up code, the dispatch table and the core operations.
// The rule for every operation: check the payload again here. The agent runs as root, so a value
// that reaches a command line or a config file should match a strict pattern first.

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"net/url"
	"os/user"

	"golang.org/x/sys/unix"
	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/layout"
	"otonopanel/v3/internal/phprt"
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
	reservedAccountNames = map[string]bool{"backups": true, "nginx": true, "apache": true, "nobody": true, "lswrkr": true}
	// Mail local part: dot-atom subset, no spaces or Postfix map metacharacters.
	mailLocalRE = regexp.MustCompile(`^[a-z0-9_%+-]+(\.[a-z0-9_%+-]+)*$`)
	domainRE    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	// ftpVirtualRE matches extra FTP logins of the form login@domain.
	ftpVirtualRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}@[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
)

func main() {
	// The Web Disk service runs this binary as the account user, not as the agent.
	if len(os.Args) == 3 && os.Args[1] == "webdisk-serve" {
		webdiskServe(os.Args[2])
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
	// A panel update runs this binary as a separate unit (see selfupdate.go).
	if len(os.Args) == 6 && os.Args[1] == "update-apply" {
		updateApply(os.Args[2], os.Args[3], os.Args[4], os.Args[5])
		return
	}
	log.SetFlags(log.LstdFlags | log.LUTC)
	inheritPolicySockets() // before anything below runs a command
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
	go panelBackupSchedule()
	go sweepMailModes()
	go upgradeFilterTransport() // Postfix's reload must not wait for the agent's own start
	// PHP-FPM: one master per account (fpm_account.go). The drop-in comes first, before
	// any site is applied; pools of older setups move over after the web stack recovery
	// below.
	ensureFPMRuntimeDirKept()
	go func() {
		for range time.Tick(5 * time.Minute) {
			refreshUpdatedFPMs()
		}
	}()
	go greylistListen(newGreylistStore())
	go sendLimitListen()
	go ensurePolicySocket()
	recoverMoves()
	go startAgentTLS()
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
			// Under the stack lock, after a switch's rollback: site changes wait meanwhile.
			migrateSharedPools()
		}()
	}
	go csfRecover()       // an unconfirmed CSF switch whose timer is gone goes back to firewalld
	go olsHtaccessWatch() // OpenLiteSpeed: a changed .htaccess is live within 10 s (ols_htaccess.go)
	go func() {           // jailed-shell mounts are lost on reboot, and each jail's /etc copy is refreshed (jailshell.go)
		jailShellRecover()
		for range time.Tick(time.Minute) {
			jailShellRecover()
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
			time.Sleep(time.Hour)
		}
	}()
	go func() { // File Manager trash: entries older than the Tweak setting (file_manager.go)
		for {
			trashPurge()
			time.Sleep(time.Hour)
		}
	}()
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
	socket := os.Getenv("OTONO_AGENT_SOCKET")
	if socket == "" {
		socket = "/run/otono/agent.sock"
	}
	hostname, _ := os.Hostname()
	_ = layout.Default().WriteNode(hostname, "control", "unix://"+socket)
	if err := os.MkdirAll(filepath.Dir(socket), 0750); err != nil {
		log.Fatal(err)
	}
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

// handle serves one request on the main agent socket (1 MiB at most).
func handle(conn net.Conn) { serve(conn, nil, 1<<20) }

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
	if agent.LongOp(req.Op) {
		_ = conn.SetDeadline(time.Now().Add(6 * time.Hour)) // as long as otonod waits (internal/agent)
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
	_, _ = conn.Write(append(raw, '\n'))
}

// dispatch runs the handler for req.Op. An operation that is not listed here is refused.
// Some operations that change server-wide files take serverToolMu, so they do not overlap
// with a package install or with each other.
func dispatch(req request) (map[string]any, error) {
	// Progress of a running job (jobs.go): no lock, so it answers while the job's call runs.
	if req.Op == "job.progress" {
		return jobProgressOp(req.Payload)
	}
	jobOf(req.Payload) // a job's call: its progress log exists from here on
	// These operations write web server config: they wait while a stack switch holds the write lock.
	if webStackOps[req.Op] {
		webStackMu.RLock()
		defer webStackMu.RUnlock()
	}
	switch req.Op {
	case "node.enroll":
		return nodeEnroll(req.Payload)
	case "auth.events":
		return authEvents(req.Payload)
	case "directory.privacy":
		return directoryPrivacy(req.Payload)
	case "leech.scan":
		return leechScan(req.Payload)
	case "leech.reenable":
		return leechReenable(req.Payload)
	case "ip.blocker":
		return ipBlocker(req.Payload)
	case "web.stats":
		return withIOPriority(str(req.Payload, "ioPriority"), func() (map[string]any, error) { return webStats(req.Payload) })
	case "system.services":
		return serviceList()
	case "system.service":
		return serviceAction(req.Payload)
	case "db.status":
		return dbStatus()
	case "db.service":
		return dbService(req.Payload)
	case "system.processes":
		return processList(req.Payload)
	case "system.kill":
		return processKill(req.Payload)
	case "network.info":
		return networkInfo()
	case "account.shell":
		return accountShell(req.Payload)
	case "network.hostname":
		return networkHostname(req.Payload)
	case "network.resolvers":
		return networkResolvers(req.Payload)
	case "network.nameservers":
		return networkNameservers(req.Payload)
	case "network.ip":
		return networkIP(req.Payload)
	case "security.advisor":
		return securityAdvisor(req.Payload)
	case "mariadb.tuning":
		return mariadbTuning(req.Payload)
	case "waf.crs":
		return wafCRS(req.Payload)
	case "software.packages":
		return softwarePackages(req.Payload)
	case "dns.cluster.test":
		return dnsClusterTest(req.Payload)
	case "app.deploy":
		return appDeploy(req.Payload)
	case "app.control":
		return appControl(req.Payload)
	case "wordpress.manage":
		return wordpressManage(req.Payload)
	case "catalog.install":
		return catalogInstall(req.Payload)
	case "software.modules":
		return softwareModules(req.Payload)
	case "wordpress.install":
		return wordpressInstall(req.Payload)
	case "terminal.exec":
		return terminalExec(req.Payload)
	case "terminal.root":
		return terminalRoot(req.Payload)
	case "root-terminal.status", "root-terminal.enable", "root-terminal.disable":
		return rootTerminalOp(req.Op, req.Payload)
	case "security.scan":
		return securityScan(req.Payload)
	case "mail.queue":
		return mailQueue(req.Payload)
	case "mail.tracking":
		return mailTracking(req.Payload)
	case "git.deploy":
		return gitDeploy(req.Payload)
	case "cron.list":
		return cronList(req.Payload)
	case "cron.add":
		return cronAdd(req.Payload)
	case "cron.delete":
		return cronDelete(req.Payload)
	case "node.ping":
		return map[string]any{"agent": "otono-agent-v3", "time": time.Now().UTC().Format(time.RFC3339)}, nil
	case "system.info":
		host, _ := os.Hostname()
		return map[string]any{"hostname": host, "os": "AlmaLinux", "agent": "otono-agent-v3"}, nil
	case "account.provision":
		serverToolMu.Lock()
		defer serverToolMu.Unlock() // it applies the first site, as site.apply does
		return accountProvision(req.Payload)
	case "account.create":
		return accountCreate(req.Payload)
	case "account.move":
		return accountMove(req.Payload)
	case "account.convert.copy": // Convert Addon Domain to Account (account_convert.go)
		return accountConvertCopy(req.Payload)
	case "account.convert.mail":
		return accountConvertMail(req.Payload)
	case "account.convert.verify": // account_convert_check.go
		return accountConvertVerify(req.Payload)
	case "account.convert.mailsync":
		return accountConvertMailSync(req.Payload)
	case "account.convert.venv":
		return accountConvertVenv(req.Payload)
	case "account.convert.dbcheck":
		return accountConvertDBCheck(req.Payload)
	case "account.convert.release":
		serverToolMu.Lock()
		defer serverToolMu.Unlock() // drops PHP pools, as site.remove does
		return accountConvertRelease(req.Payload)
	case "account.move.status":
		return accountMoveStatus(req.Payload)
	case "account.move.cleanup":
		return accountMoveCleanup(req.Payload)
	case "server.skeleton":
		return skeletonOp(req.Payload)
	case "panel.update":
		return panelUpdate(req.Payload)
	case "panel.update.status":
		return panelUpdateStatus(req.Payload)
	case "panel.backup":
		return panelBackupNow(req.Payload)
	case "panel.backup.pack":
		return panelBackupPack(req.Payload)
	case "drift.facts":
		return driftFacts(req.Payload)
	case "panel.backups":
		return panelBackupList(req.Payload)
	case "server.time":
		return timeStatus(req.Payload)
	case "server.time.set":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return timeSet(req.Payload)
	case "network.ptr":
		return ptrCheck(req.Payload)
	case "watchdog":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return watchdogOp(req.Payload)
	case "config.file":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return configFile(req.Payload)
	case "config.postfix":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return postfixSettings(req.Payload)
	case "php.fpm.global":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return fpmGlobal(req.Payload)
	case "account.suspend":
		return accountState(req.Payload, false)
	case "account.unsuspend":
		return accountState(req.Payload, true)
	// The second name for a terminate that keeps the home: an agent too old to know keepHome
	// refuses it instead of deleting the home.
	case "account.terminate", "account.terminate.keephome":
		return accountTerminate(req.Payload)
	case "account.limits":
		return accountLimits(req.Payload)
	case "account.resources":
		return accountResources(req.Payload)
	case "account.usage":
		return accountUsage(req.Payload)
	case "security.center":
		return securityCenterStatus(req.Payload)
	case "security.forkbomb":
		return securityForkBomb(req.Payload)
	case "security.compilers":
		serverToolMu.Lock()
		defer serverToolMu.Unlock() // chgrp/chmod of package files
		return securityCompilers(req.Payload)
	case "security.smtp":
		return securitySMTP(req.Payload)
	case "security.hostaccess":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return securityHostAccess(req.Payload)
	case "security.isolation":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return securityIsolation(req.Payload)
	case "security.prockill":
		return securityProcessKill(req.Payload)
	case "detect.processes": // site-compromise detections (detect_*.go, docs/DETECTIONS.md)
		return detectProcesses(req.Payload)
	case "detect.kill":
		return detectKill(req.Payload)
	case "detect.mail":
		return detectMail(req.Payload)
	case "detect.weblog":
		return detectWeblog(req.Payload)
	case "detect.files":
		return detectFiles(req.Payload)
	case "detect.wpverify":
		return detectWPVerify(req.Payload)
	case "detect.wphash":
		return detectWPHash(req.Payload)
	case "detect.quarantine":
		return detectQuarantine(req.Payload)
	case "detect.db":
		return detectDB(req.Payload)
	case "detect.wpadmin":
		return detectWPAdmin(req.Payload)
	case "detect.cloak":
		return detectCloak(req.Payload)
	case "detect.mailhold":
		return detectMailHold(req.Payload)
	case "phptrace.set": // writes a pool: waits while a stack switch runs
		webStackMu.RLock()
		defer webStackMu.RUnlock()
		return phptraceSet(req.Payload)
	case "phptrace.collect":
		webStackMu.RLock()
		defer webStackMu.RUnlock()
		return phptraceCollect(req.Payload)
	case "phptrace.sweep": // no input; stops traces nobody collects
		webStackMu.RLock()
		defer webStackMu.RUnlock()
		return phptraceSweep(req.Payload)
	case "phptrace.install":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return phptraceInstall(req.Payload)
	case "phptrace.status":
		return phptraceStatus(req.Payload)
	case "monitor.check":
		return monitorCheck(req.Payload)
	case "monitor.action":
		return monitorAction(req.Payload)
	case "account.ip":
		return accountIP(req.Payload)
	case "site.remove":
		domain := strings.ToLower(str(req.Payload, "domain"))
		if !domainRE.MatchString(domain) {
			return nil, errors.New("invalid domain")
		}
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		cleanupSite(domain, str(req.Payload, "account"))
		return map[string]any{"domain": domain, "removed": true}, nil
	case "site.apply":
		serverToolMu.Lock()
		defer serverToolMu.Unlock() // not during a package or stack change
		return siteApply(req.Payload)
	case "database.create":
		return databaseCreate(req.Payload)
	case "database.user.delete":
		return databaseUserDelete(req.Payload)
	case "database.delete":
		return databaseDelete(req.Payload)
	case "database.password":
		return databasePassword(req.Payload)
	case "database.remote":
		return databaseRemote(req.Payload)
	case "database.stats":
		return databaseStats(req.Payload)
	case "database.remote-service":
		return databaseRemoteService(req.Payload)
	case "mail.import":
		return mailImport(req.Payload)
	case "mail.dmarc":
		return dmarcOp(req.Payload)
	case "logs.prune":
		return logsPrune(req.Payload)
	case "mail.home.move":
		return mailHomeMove(req.Payload)
	case "backup.create":
		return withIOPriority(str(req.Payload, "ioPriority"), func() (map[string]any, error) {
			return backupSnapshot(req.Payload)
		})
	case "backup.home":
		return withIOPriority(str(req.Payload, "ioPriority"), func() (map[string]any, error) { return backupHome(req.Payload) })
	case "backup.home.restore":
		return withIOPriority(str(req.Payload, "ioPriority"), func() (map[string]any, error) { return backupHomeRestore(req.Payload) })
	case "backup.account.restore":
		return withIOPriority(str(req.Payload, "ioPriority"), func() (map[string]any, error) { return backupAccountRestore(req.Payload) })
	case "backup.restore":
		if path := str(req.Payload, "path"); strings.HasPrefix(path, "/var/backups/otono/snapshots/") {
			return backupSnapshotRestore(req.Payload)
		}
		return backupRestore(req.Payload)
	case "backup.browse":
		return backupBrowse(req.Payload)
	case "backup.adopt":
		return backupAdopt(req.Payload)
	case "backup.panel":
		return backupPanel(req.Payload)
	case "backup.partial":
		return backupPartial(req.Payload)
	case "backup.engine":
		return backupEngine(req.Payload)
	case "backup.read":
		return backupRead(req.Payload)
	case "backup.remove":
		return backupRemove(req.Payload)
	case "backup.prune":
		return backupPrune(req.Payload)
	case "backup.archive":
		return backupArchive(req.Payload)
	case "file.list":
		return fileList(req.Payload)
	case "file.read":
		return fileRead(req.Payload)
	case "file.write":
		return fileWrite(req.Payload)
	case "file.upload.chunk":
		return fileUploadChunk(req.Payload)
	case "file.download.chunk":
		return fileDownloadChunk(req.Payload)
	case "file.mkdir":
		return fileMkdir(req.Payload)
	case "file.delete":
		return fileDelete(req.Payload)
	case "file.rename":
		return fileRename(req.Payload)
	case "file.copy":
		return fileCopy(req.Payload)
	case "file.chmod":
		return fileChmod(req.Payload)
	case "file.archive":
		return fileArchive(req.Payload)
	case "file.extract":
		return fileExtract(req.Payload)
	case "metrics.snapshot":
		return metricsSnapshot(req.Payload)
	case "mail.tls": // status only: the certificates are chosen by name (mail_tls.go)
		return mailTLSStatus()
	case "mail.dkim":
		return mailDKIM(req.Payload)
	case "acme.dns.prepare":
		return acmeDNSPrepare(req.Payload)
	case "mail.mailbox.delete":
		return mailMailboxDelete(req.Payload)
	case "mail.mailbox.quota":
		return mailMailboxQuota(req.Payload)
	case "migration.archives":
		return migrationArchives(req.Payload)
	case "migration.inspect":
		return migrationInspect(req.Payload)
	case "migration.upload.chunk":
		return migrationUploadChunk(req.Payload)
	case "migration.restore":
		return migrationRestore(req.Payload)
	case "migration.transfer":
		return migrationTransfer(req.Payload)
	case "firewall.status":
		return firewallStatus(req.Payload)
	case "firewall.port":
		return firewallPort(req.Payload)
	case "firewall.ip":
		return firewallIP(req.Payload)
	case "firewall.reload":
		return firewallReload(req.Payload)
	case "account.isolation":
		return isolationApply(req.Payload)
	case "account.isolation.disable":
		return isolationDisable(req.Payload)
	case "backup.destination":
		return backupDestination(req.Payload)
	case "dns.apply":
		return dnsApply(req.Payload)
	case "dns.remove": // reverse zones and zones kept after a terminate; others go with their account
		domain := strings.ToLower(str(req.Payload, "domain"))
		if !domainRE.MatchString(domain) {
			return nil, errors.New("invalid zone")
		}
		cleanupDNS(domain)
		return map[string]any{"removed": domain}, nil
	case "ssl.hostname":
		return sslHostname(req.Payload)
	case "ssl.selfsigned":
		return sslSelfSigned(req.Payload)
	case "ssl.issue", "ssl.install":
		issue := sslInstall
		if req.Op == "ssl.issue" {
			issue = sslIssue
		}
		result, err := issue(req.Payload)
		if err == nil {
			go func() {
				if err := mailTLSSync(); err != nil {
					log.Printf("mail tls: %v", err)
				}
			}()
		} // a new or renewed certificate may be for mail
		return result, err
	case "pma.sso":
		return pmaSSO(req.Payload)
	case "ftp.create":
		return ftpCreate(req.Payload)
	case "ftp.delete":
		return ftpDelete(req.Payload)
	case "ftp.settings":
		return ftpSettings(req.Payload)
	case "mail.domain":
		return mailDomain(req.Payload)
	case "mail.senderips":
		return mailSenderIPs(req.Payload)
	case "mail.mailbox":
		return mailMailbox(req.Payload)
	case "radicale.sync":
		return radicaleSync(req.Payload)
	case "mail.sso":
		return mailSSO(req.Payload)
	case "mail.forwarder":
		return mailForwarder(req.Payload)
	case "mail.sieve":
		return mailSieve(req.Payload)
	case "mail.smtpchecks":
		return mailSMTPChecks(req.Payload)
	case "mail.security":
		return mailSecurity(req.Payload)
	case "mail.scanners":
		return mailScanners(req.Payload)
	case "mail.mailscanner":
		return mailScannerOp(req.Payload)
	case "mail.scan":
		return mailScan(req.Payload)
	case "web.stack":
		return webStack(req.Payload)
	case "lsws":
		return lswsOp(req.Payload)
	case "mail.filter":
		return mailFilter(req.Payload)
	case "mail.outhold":
		return mailOuthold(req.Payload)
	case "mail.relay":
		return mailRelay(req.Payload)
	case "logs.retention":
		return logsRetention(req.Payload)
	case "geoip.update":
		return geoipUpdate(req.Payload)
	case "php.configure":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return phpConfigure(req.Payload)
	case "php.extension":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return phpExtension(req.Payload)
	case "php.stack":
		return phpStack(req.Payload)
	case "php.userini":
		return phpUserINI(req.Payload)
	case "account.diskusage":
		return accountDiskUsage(req.Payload)
	case "account.inodes":
		return accountInodes(req.Payload)
	case "php.site":
		return phpSite(req.Payload)
	case "site.htaccess":
		return siteHtaccess(req.Payload)
	case "ssh.keys":
		return sshKeys(req.Payload)
	case "mail.catchall":
		return mailCatchall(req.Payload)
	case "mail.domain.delete":
		return mailDomainDelete(req.Payload)
	case "site.log":
		return siteLog(req.Payload)
	case "nginx.settings":
		return nginxSettingsOp(req.Payload)
	case "nginx.cache.purge":
		return nginxCachePurge(req.Payload)
	case "csf":
		return csfOp(req.Payload)
	case "fail2ban":
		return fail2banOp(req.Payload)
	case "lsadmin":
		return lsadminOp(req.Payload)
	case "webdisk.sync":
		return webdiskSync(req.Payload)
	case "site.rawlogs":
		return siteRawLogs(req.Payload)
	case "site.rawlog.chunk":
		return siteRawLogChunk(req.Payload)
	case "gpg.keys":
		return gpgKeys(req.Payload)
	case "gpg.import":
		return gpgImport(req.Payload)
	case "gpg.generate":
		return gpgGenerate(req.Payload)
	case "gpg.export":
		return gpgExport(req.Payload)
	case "gpg.delete":
		return gpgDelete(req.Payload)
	case "mail.list":
		return mailListOp(req.Payload)
	case "mail.routing":
		return mailRouting(req.Payload)
	case "mail.cleanup":
		return mailCleanup(req.Payload)
	default:
		return nil, fmt.Errorf("operation %q is not allowed", req.Op)
	}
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

// accountProvision creates an account in one call: the Linux user and home, then the
// first site and the DNS zone when the payload has them. When a later step fails, the
// earlier ones are removed again.
func accountProvision(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	domain := str(payload, "domain")
	home := str(payload, "homeDir")
	if !usernameRE.MatchString(username) || !domainRE.MatchString(domain) || reservedAccountNames[username] {
		return nil, errors.New("invalid account identity")
	}
	if !strings.HasPrefix(home, "/home/") && !strings.HasPrefix(home, "/home2/") && !strings.HasPrefix(home, "/srv/home/") {
		return nil, errors.New("invalid home directory")
	}
	steps := []string{}
	site, _ := payload["site"].(map[string]any)
	dns, _ := payload["dns"].(map[string]any)
	// userCreated is true when neither the Linux user nor the home existed before this
	// call. It decides whether a failed step removes the user and the home again.
	userCreated := false
	if _, err := user.Lookup(username); err != nil {
		if _, err := os.Stat(home); os.IsNotExist(err) {
			userCreated = true
		}
	}
	if _, err := accountCreate(payload); err != nil {
		if userCreated {
			cleanupAccount(username, home)
		}
		return nil, err
	}
	steps = append(steps, "linux-user", "home", "flat-config")

	if site != nil && str(site, "domain") != "" {
		site["account"] = username
		if _, err := siteApply(site); err != nil {
			cleanupSite(domain, username)
			if userCreated {
				cleanupAccount(username, home)
			}
			return nil, fmt.Errorf("site step failed: %w", err)
		}
		steps = append(steps, "vhost")
	}
	if dns != nil && str(dns, "domain") != "" {
		dnsDomain := strings.ToLower(str(dns, "domain"))
		_, zoneErr := os.Stat(filepath.Join(zoneDir, dnsDomain+".zone"))
		if _, err := dnsApply(dns); err != nil {
			cleanupSite(domain, username)
			// Only a zone this call created: an existing one keeps its DNSSEC keys.
			if os.IsNotExist(zoneErr) {
				cleanupDNS(dnsDomain)
			}
			if userCreated {
				cleanupAccount(username, home)
			}
			return nil, fmt.Errorf("dns step failed: %w", err)
		}
		steps = append(steps, "dns-zone")
	}
	return map[string]any{"username": username, "domain": domain, "steps": steps, "provisioned": true}, nil
}

// cleanupSite removes everything the web servers and PHP hold for one site: the NGINX
// and Apache configs, the certificate, the FPM pools and the OpenLiteSpeed vhost.
func cleanupSite(domain, username string) {
	safe := strings.ReplaceAll(domain, ".", "_")
	_ = os.Remove("/etc/nginx/conf.d/otono-" + safe + ".conf")
	_ = os.Remove("/etc/httpd/conf.d/otono-" + safe + ".conf")
	if domainRE.MatchString(domain) { // the site's certificate goes with it
		_ = os.Remove(filepath.Join("/etc/otono/ssl", domain+".crt"))
		_ = os.Remove(filepath.Join("/etc/otono/ssl", domain+".key"))
		_ = os.Remove(filepath.Join(acmeHTTPDir, domain))
	}
	_ = reloadNginx()
	_ = exec.Command("systemctl", "reload", httpdUnit()).Run()
	if usernameRE.MatchString(username) {
		removeSitePools(username+"-"+safe, "")
	}
	olsRemoveSites(func(site olsSite) bool { return site.Domain == domain })
}

const (
	zonesConfPath = "/etc/named/otono-zones.conf"
	zoneDir       = "/var/named/otono"
)

// zonesConfMu serialises every read-modify-write of zonesConfPath.
var zonesConfMu sync.Mutex

var ddnsSecretRE = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)

// writeZonesConf replaces the zone include. It holds the TSIG secrets of
// dynamic-update keys, so only root and named may read it. Mode, owner and
// label are set on the temporary file, so named never sees an unreadable one.
func writeZonesConf(data []byte) error {
	temp := zonesConfPath + ".otono-tmp"
	_ = os.Remove(temp)
	if err := os.WriteFile(temp, data, 0640); err != nil {
		return err
	}
	fail := func(err error) error { _ = os.Remove(temp); return err }
	if err := os.Chmod(temp, 0640); err != nil {
		return fail(err)
	}
	if out, err := exec.Command("chown", "root:named", temp).CombinedOutput(); err != nil {
		return fail(fmt.Errorf("chown %s: %s", temp, strings.TrimSpace(string(out))))
	}
	_ = exec.Command("chcon", "-t", "named_conf_t", temp).Run() // fails only without SELinux
	if err := os.Rename(temp, zonesConfPath); err != nil {
		return fail(err)
	}
	return nil
}

// commitZonesConf writes data and checks the named configuration. When the
// check fails, the previous content goes back.
func commitZonesConf(data, previous []byte) error {
	if err := writeZonesConf(data); err != nil {
		return err
	}
	if out, err := exec.Command("named-checkconf").CombinedOutput(); err != nil {
		if rerr := writeZonesConf(previous); rerr != nil {
			log.Printf("restore %s: %v", zonesConfPath, rerr)
		}
		return fmt.Errorf("named-checkconf: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// secureZonesConf fixes the mode of a zone include written by older agents (0644).
func secureZonesConf() {
	info, err := os.Stat(zonesConfPath)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	zonesConfMu.Lock()
	defer zonesConfMu.Unlock()
	if err := os.Chmod(zonesConfPath, 0640); err != nil {
		log.Printf("chmod %s: %v", zonesConfPath, err)
	}
	if err := exec.Command("chown", "root:named", zonesConfPath).Run(); err != nil {
		log.Printf("chown %s: %v", zonesConfPath, err)
	}
}

// cleanupDNS removes a zone from the include file, then deletes its files and keys.
func cleanupDNS(domain string) {
	domain = strings.ToLower(domain)
	if !domainRE.MatchString(domain) {
		return
	}
	safe := strings.ReplaceAll(domain, ".", "_")
	zonePath := filepath.Join(zoneDir, domain+".zone")
	zonesConfMu.Lock()
	defer zonesConfMu.Unlock()
	raw, err := os.ReadFile(zonesConfPath)
	if err != nil && !os.IsNotExist(err) {
		log.Printf("cleanup DNS %s: %v", domain, err)
		return
	}
	if err == nil {
		keyLine := "key \"otono-" + safe + "\""
		var kept []string
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.Contains(line, "zone \""+domain+"\"") || strings.HasPrefix(strings.TrimSpace(line), keyLine) || strings.HasPrefix(strings.TrimSpace(line), acmeKeyLine(domain)) {
				continue
			}
			if strings.TrimSpace(line) != "" {
				kept = append(kept, line)
			}
		}
		if err := commitZonesConf([]byte(strings.Join(kept, "\n")+"\n"), raw); err != nil {
			log.Printf("cleanup DNS %s: %v", domain, err)
			return
		}
	}
	// The ACME key is gone from the include; its file goes even when the zone files stay.
	removeAcmeKey(domain)
	// Reload first: with inline signing, named keeps writing the signed copy
	// and its journal while the zone is still loaded. If named did not drop
	// the zone, keep its files and keys.
	if err := exec.Command("systemctl", "reload", "named").Run(); err != nil && exec.Command("systemctl", "is-active", "--quiet", "named").Run() == nil {
		log.Printf("cleanup DNS %s: reload named: %v; zone files kept", domain, err)
		return
	}
	// An explicit list: ".zone" is a TLD, so a glob would reach other domains.
	for _, suffix := range []string{"", ".tmp", ".jnl", ".jbk", ".signed", ".signed.jnl", ".signed.jbk"} {
		_ = os.Remove(zonePath + suffix)
	}
	_ = os.Remove("/var/lib/otono-agent/zone-" + safe + ".failed")
	keys, _ := filepath.Glob(filepath.Join(zoneDir, "K"+domain+".+*"))
	for _, key := range keys {
		_ = os.Remove(key)
	}
}

// cleanupAccount undoes accountCreate: the Linux user, its home and its layout folder.
func cleanupAccount(username, home string) {
	_ = exec.Command("userdel", "-r", username).Run()
	// userdel may have failed (a process still runs): the folder then stays, or a retry would
	// take the user for a person's login (accountCreate).
	if _, err := user.Lookup(username); err != nil {
		if dir, err := layout.Default().AccountDir(username); err == nil {
			_ = os.RemoveAll(dir)
		}
	}
	_ = os.RemoveAll(home)
}

// accountCreate makes the Linux user (when the home does not exist yet), the standard
// folders, the placeholder page and the quota, and records the account in the layout.
func accountCreate(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	domain := str(payload, "domain")
	home := str(payload, "homeDir")
	if !usernameRE.MatchString(username) || reservedAccountNames[username] {
		return nil, errors.New("invalid username")
	}
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	if !strings.HasPrefix(home, "/home/") && !strings.HasPrefix(home, "/home2/") && !strings.HasPrefix(home, "/srv/home/") {
		return nil, errors.New("home directory is outside managed roots")
	}
	// A clean path that ends with the username: no ".." and no other account's home.
	if filepath.Base(home) != username || filepath.Clean(home) != home {
		return nil, errors.New("home directory must end with the username")
	}
	// An existing Linux user must be a panel account with this home. Otherwise the panel
	// would take over a system user (vmail, sshd) or another person's home. The account's
	// folder in /etc/otono/accounts, which only root makes, tells it from a person's login
	// with a home of the same form.
	_, lookupErr := user.Lookup(username)
	if lookupErr == nil {
		if err := panelUserHome(username, home); err != nil || !panelAccount(username) {
			return nil, fmt.Errorf("the Linux user %s exists and is not a panel account with this home", username)
		}
	}
	// useradd only for a missing user. A panel user whose home is gone (a clean-up whose
	// userdel failed) gets the home back from the MkdirAll and chown below.
	if lookupErr != nil {
		args := []string{"-d", home, "-s", "/bin/bash", username}
		if _, err := os.Stat(home); os.IsNotExist(err) {
			args = append([]string{"-m"}, args...)
		}
		if err := exec.Command("useradd", args...).Run(); err != nil {
			return nil, fmt.Errorf("useradd: %w", err)
		}
		// Now, not with WriteAccount at the end: a retry after a step below failed must find
		// that this user is the panel's.
		dir, err := layout.Default().AccountDir(username)
		if err == nil {
			err = os.MkdirAll(dir, 0750)
		}
		if err != nil {
			return nil, fmt.Errorf("account folder: %w", err)
		}
	}
	if err := os.MkdirAll(home, 0750); err != nil {
		return nil, err
	}
	for dir, mode := range map[string]os.FileMode{"public_html": 0755, "logs": 0750, "tmp": 0750, ".ssh": 0700} {
		if err := accountFolder(home, dir, mode); err != nil {
			return nil, err
		}
	}
	if info, err := os.Stat("/etc/otono/skeleton"); err == nil && info.IsDir() {
		if out, err := exec.Command("rsync", "-a", "--ignore-existing", "/etc/otono/skeleton/", home+"/").CombinedOutput(); err != nil {
			return nil, fmt.Errorf("skeleton copy: %s", strings.TrimSpace(string(out)))
		}
	}
	if out, err := exec.Command("chown", "-R", username+":"+username, home).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("home ownership: %s", strings.TrimSpace(string(out)))
	}
	openHome(home)
	index := filepath.Join(home, "public_html", "index.html")
	// O_EXCL: an existing file or link (the user's own index, or a link a copied site
	// brought) is left alone; root neither writes through nor chmods a link's target.
	if f, err := os.OpenFile(index, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644); err == nil {
		_, _ = f.WriteString("<!doctype html><html><head><title>" + domain + "</title></head><body><h1>" + domain + "</h1><p>Hosted by Otono Panel v3.</p></body></html>\n")
		_ = f.Chmod(0644)
		_ = f.Close()
	}
	diskMB := intValue(payload, "diskMb", 0)
	if inodes := intValue(payload, "inodes", 0); diskMB > 0 || inodes > 0 {
		_, _ = setQuota(username, home, diskMB, inodes)
	}
	if err := layout.Default().WriteAccount(layout.Account{
		Username: username, Domain: domain, Home: home, Status: "active",
		Package: str(payload, "package"), FeatureListID: int64(intValue(payload, "featureListId", 0)),
		DiskMB: int64(diskMB), BandwidthMB: int64(intValue(payload, "bandwidthMb", 0)),
		PHPVersion: str(payload, "phpVersion"), IPAddress: str(payload, "ipAddress"),
	}); err != nil {
		return nil, fmt.Errorf("write account layout: %w", err)
	}
	return map[string]any{"username": username, "home": home, "domain": domain, "created": true}, nil
}

// accountFolder makes home/name with mode. An existing home (a retried provision, a
// conversion's copy) is the user's, whose processes may run: a link there, or one swapped in
// meanwhile, must not make root chmod its target. Mkdir follows no link in the last part.
func accountFolder(home, name string, mode os.FileMode) error {
	path := filepath.Join(home, name)
	if err := os.Mkdir(path, mode); err != nil && !os.IsExist(err) {
		return err
	}
	dir, err := openDirNoFollow(home, path)
	if err != nil {
		return fmt.Errorf("%s is a link or not a folder; move it away first (%w)", path, err)
	}
	defer dir.Close()
	return dir.Chmod(mode)
}

// accountState suspends (active false) or unsuspends an account: the home is closed
// with mode 0 or opened again, and the password is locked or unlocked.
func accountState(payload map[string]any, active bool) (map[string]any, error) {
	username := str(payload, "username")
	home := str(payload, "homeDir")
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid account")
	}
	home, err := cleanManagedHome(home)
	if err != nil {
		return nil, err
	}
	if moveInProgress(username) {
		return nil, errors.New("the account is being moved; wait for the move to finish")
	}
	if !active {
		// First, so no mail meets the closed home; on failure nothing else has changed.
		if err := mailSuspend(username, stringList(payload["mailDomains"])); err != nil {
			return nil, fmt.Errorf("suspend mail: %w", err)
		}
		// Before the lock, so the socket cannot respawn it. On failure the socket stays
		// bound and the service refuses while the home is locked.
		if err := stopWebdisk(username); err != nil {
			log.Printf("suspend %s: %v", username, err)
		}
	}
	if active {
		openHome(home)
	} else {
		_ = os.Chmod(home, 0)
	}
	if active {
		_ = exec.Command("usermod", "-U", username).Run()
		if err := startWebdisk(username); err != nil {
			log.Printf("unsuspend %s: %v", username, err)
		}
	} else {
		_ = exec.Command("usermod", "-L", username).Run()
	}
	status := "suspended"
	result := map[string]any{"username": username}
	if active {
		status = "active"
		// After the home opened: the spooled mail goes into it. A failure fails the job (the
		// account is open; running unsuspend again finishes the mail part).
		if err := mailUnsuspend(username); err != nil {
			_ = layout.Default().UpdateStatus(username, status)
			return nil, fmt.Errorf("unsuspend mail: %w", err)
		}
	}
	_ = layout.Default().UpdateStatus(username, status)
	result["status"] = status
	return result, nil
}

// ensureApache writes Apache's base config for the current stack, applies the handler
// hardening, tests the config and starts or reloads Apache.
func ensureApache() error {
	// Listen lines and server-wide hosts for the web stack (webstack.go).
	if err := renderApacheBase(currentStack()); err != nil {
		return err
	}
	if s := currentStack(); s == "apache" || s == "lsws" {
		if _, err := unbindSites("/etc/httpd/conf.d/otono-*.conf", "", unbindApacheConf, "httpd", "-t"); err != nil {
			log.Printf("web stack: %v", err)
		}
	}
	_ = exec.Command("usermod", "-aG", "nginx", "apache").Run()
	_ = exec.Command("setsebool", "-P", "httpd_can_network_connect", "1").Run()
	hardenWebHandlers()
	if out, err := exec.Command("httpd", "-t").CombinedOutput(); err != nil {
		return fmt.Errorf("httpd test: %s", strings.TrimSpace(string(out)))
	}
	if webStackSwitching.Load() {
		return nil
	} // the switch starts the servers itself
	if err := exec.Command("systemctl", "enable", "--now", httpdUnit()).Run(); err != nil {
		return fmt.Errorf("httpd start: %w", err)
	}
	if err := reloadHTTPD(); err != nil {
		return fmt.Errorf("httpd reload: %w", err)
	}
	return nil
}

// Account .htaccess files may pick handlers (SetHandler, AddHandler, RewriteRule [H=],
// [P]), and Apache runs as a user that reads every account's app folders. So:
//   - modules whose handlers would run code or leak as apache are not loaded (Lua,
//     server-status/info, the HTTP-type proxies: SSRF); proxy_fcgi stays for PHP;
//   - the stock "www" FPM pools (apache user; phpMyAdmin and webmail) get an
//     open_basedir, so a handler pointed at them cannot run an account's script.
//
// Account pools have their own open_basedir; CGI and SSI exec are off by AllowOverride.
var (
	hardenOffRE   = regexp.MustCompile(`(?m)^([[:blank:]]*LoadModule (?:info|status|lua|cgid?|proxy_(?:ajp|balancer|connect|express|fdpass|ftp|http|http2|hcheck|scgi|uwsgi|wstunnel))_module .*)$`)
	hardenWWWDirs = "/usr/share/phpMyAdmin:/etc/phpMyAdmin:/var/lib/phpMyAdmin:/usr/share/roundcubemail:/etc/roundcubemail:/var/lib/roundcubemail:/var/log/roundcubemail:/usr/share/php:/usr/share/pear:/var/lib/php:/etc/mime.types"
	hardenWWWTmp  = "/var/lib/php/otono-www-tmp" // inside /var/lib/php; the shared /tmp is reachable by account PHP
)

// htaccessOptions are the Options an .htaccess may set. ExecCGI and Includes (SSI exec)
// run nothing once mod_cgi and mod_cgid are unloaded (hardenWebHandlers); while either
// is loaded they stay out, and an .htaccess naming them gives a 500.
func htaccessOptions() string {
	out, _ := exec.Command("httpd", "-M").Output()
	if strings.Contains(string(out), " cgi_module ") || strings.Contains(string(out), " cgid_module ") || len(out) == 0 { // not authnz_fcgi_module
		return "Indexes,SymLinksIfOwnerMatch,MultiViews,IncludesNOEXEC"
	}
	return "Indexes,SymLinksIfOwnerMatch,MultiViews,IncludesNOEXEC,Includes,ExecCGI"
}

// htaccessDirectives are the FileInfo directives an account's .htaccess may use.
const htaccessDirectives = "RewriteEngine RewriteBase RewriteCond RewriteRule RewriteOptions Redirect RedirectMatch RedirectPermanent RedirectTemp ErrorDocument Header RequestHeader SetEnv UnsetEnv SetEnvIf SetEnvIfNoCase SetEnvIfExpr BrowserMatch BrowserMatchNoCase AddType RemoveType ForceType AddCharset AddDefaultCharset AddEncoding AddLanguage DefaultLanguage LanguagePriority ForceLanguagePriority AddOutputFilterByType AcceptPathInfo FileETag Substitute SetOutputFilter AddOutputFilter RemoveOutputFilter SetHandler AddHandler RemoveHandler"

// remoteIPConf makes Apache see the client address NGINX passes on (X-Forwarded-For
// set by NGINX to the peer address, trusted only from loopback). Without it every request comes from
// 127.0.0.1: .htaccess IP rules, logs and leech protection would see the proxy only.
// otonocombined logs %a (the restored client) where combined logs %h (the proxy).
const remoteIPConfPath = "/etc/httpd/conf.d/00-otono-remoteip.conf"
const remoteIPConf = "# Otono Panel: client address from NGINX (generated; edits are overwritten)\n<IfModule remoteip_module>\n    RemoteIPHeader X-Forwarded-For\n    RemoteIPInternalProxy 127.0.0.1 ::1\n</IfModule>\nLogFormat \"%a %l %u %t \\\"%r\\\" %>s %b \\\"%{Referer}i\\\" \\\"%{User-Agent}i\\\"\" otonocombined\n"

// ensureRemoteIP writes or removes remoteIPConf to match the web stack (see above).
func ensureRemoteIP() {
	if currentStack() == "apache" || currentStack() == "lsws" {
		// Apache (or LiteSpeed) answers clients itself: no proxy header is to be trusted.
		if fileExists(remoteIPConfPath) && os.Remove(remoteIPConfPath) == nil {
			_ = reloadHTTPD()
		}
		return
	}
	old, readErr := os.ReadFile(remoteIPConfPath)
	if readErr == nil && string(old) == remoteIPConf {
		return
	}
	if err := os.WriteFile(remoteIPConfPath, []byte(remoteIPConf), 0644); err != nil {
		log.Printf("web hardening: %v", err)
		return
	}
	if out, err := exec.Command("httpd", "-t").CombinedOutput(); err != nil {
		log.Printf("web hardening: remoteip config refused, removed: %s", strings.TrimSpace(string(out)))
		if readErr == nil {
			_ = os.WriteFile(remoteIPConfPath, old, 0644)
		} else {
			_ = os.Remove(remoteIPConfPath)
		}
		return
	}
	_ = reloadHTTPD()
}

// hardenMu serialises hardenWebHandlers: the start-up goroutine and a web stack install
// may run it at once.
var hardenMu sync.Mutex

// hardenWebHandlers applies the rules described above hardenOffRE. Each change is tested
// (httpd -t, php-fpm -t) and taken back when the test fails.
func hardenWebHandlers() {
	hardenMu.Lock()
	defer hardenMu.Unlock()
	ensureRemoteIP()
	// A web server installed after the homes were closed needs its ACL entry in each.
	refreshClosedHomes()
	restore := map[string][]byte{}
	files, _ := filepath.Glob("/etc/httpd/conf.modules.d/*.conf")
	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil || !hardenOffRE.Match(raw) {
			continue
		}
		if os.WriteFile(path, hardenOffRE.ReplaceAll(raw, []byte("#otono-off#$1")), 0644) == nil {
			restore[path] = raw
		}
	}
	if len(restore) > 0 {
		if out, err := exec.Command("httpd", "-t").CombinedOutput(); err != nil {
			log.Printf("web hardening: httpd test failed, modules left loaded: %s", strings.TrimSpace(string(out)))
			for path, raw := range restore {
				_ = os.WriteFile(path, raw, 0644)
			}
		} else {
			_ = reloadHTTPD()
		}
	}
	pools, _ := filepath.Glob("/etc/php-fpm.d/www.conf")
	remi, _ := filepath.Glob("/etc/opt/remi/*/php-fpm.d/www.conf")
	for _, path := range append(pools, remi...) {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		const marker = "\n; Otono Panel: this pool runs as apache"
		block := marker + ", which account .htaccess handlers can reach:\n; it may only run phpMyAdmin and webmail.\nphp_admin_value[open_basedir] = " + hardenWWWDirs + "\nphp_admin_value[upload_tmp_dir] = " + hardenWWWTmp + "\nphp_admin_value[sys_temp_dir] = " + hardenWWWTmp + "\n"
		base := string(raw)
		if i := strings.Index(base, marker); i >= 0 {
			base = base[:i]
		} // an older block of ours is replaced
		if strings.HasSuffix(string(raw), block) || regexp.MustCompile(`(?m)^\s*php_admin_value\[open_basedir\]`).MatchString(base) {
			continue
		}
		if err := os.MkdirAll(hardenWWWTmp, 0700); err != nil {
			continue
		}
		_ = exec.Command("chown", "apache:apache", hardenWWWTmp).Run()
		_ = exec.Command("restorecon", hardenWWWTmp).Run()
		if err := os.WriteFile(path, []byte(base+block), 0644); err != nil {
			continue
		}
		service := "php-fpm"
		if strings.HasPrefix(path, "/etc/opt/remi/") {
			service = strings.Split(path, "/")[4] + "-php-fpm"
		}
		test := exec.Command("php-fpm", "-t")
		if service != "php-fpm" {
			test = exec.Command("/opt/remi/"+strings.Split(path, "/")[4]+"/root/usr/sbin/php-fpm", "-t")
		}
		if out, err := test.CombinedOutput(); err != nil {
			log.Printf("web hardening: %s test failed, left as it was: %s", path, strings.TrimSpace(string(out)))
			_ = os.WriteFile(path, raw, 0644)
			continue
		}
		_ = exec.Command("systemctl", "try-reload-or-restart", service).Run()
	}
}

// siteApply writes and activates one site. In order: checks, the document root, the PHP
// pool or OpenLiteSpeed vhost, the Apache and NGINX configs, then the reloads. Each
// config is tested before a reload, and a failed test puts the previous file back.
func siteApply(payload map[string]any) (result map[string]any, err error) {
	// Steps that already took effect (a new PHP pool, an OpenLiteSpeed vhost) register an
	// undo; any later failure runs them in reverse so the site keeps its previous setup.
	var undos []func()
	defer func() {
		if err != nil {
			for i := len(undos) - 1; i >= 0; i-- {
				undos[i]()
			}
		}
	}()
	domain := str(payload, "domain")
	root := str(payload, "documentRoot")
	username := str(payload, "account")
	phpVersion := str(payload, "phpVersion")
	engine := strings.ToLower(str(payload, "engine"))
	if engine == "" {
		engine = "apache"
	}
	if engine != "apache" && engine != "nginx" && engine != "openlitespeed" && engine != "litespeed" && engine != "lsws" {
		return nil, errors.New("unsupported web engine")
	}
	switch currentStack() {
	case "apache":
		if engine != "apache" {
			return nil, errors.New("this server runs the Apache web stack: every site is served by Apache")
		}
	case "openlitespeed":
		if engine != "openlitespeed" {
			return nil, errors.New("this server runs the OpenLiteSpeed web stack: every site is served by OpenLiteSpeed")
		}
	case "lsws":
		if engine != "lsws" {
			return nil, errors.New("this server runs the LiteSpeed Enterprise web stack: every site is served by LiteSpeed")
		}
	}
	if engine == "lsws" && currentStack() != "lsws" {
		return nil, errors.New("LiteSpeed Enterprise sites need the LiteSpeed Enterprise web stack")
	}
	ols := engine == "openlitespeed" || engine == "litespeed"
	ipAddress := str(payload, "ipAddress")
	// The site IP is checked and used for the LiteSpeed probe, DNS and the layout; the configs
	// listen on every address (apacheBoundRE in webstack.go).
	listenHost := ""
	if ipAddress != "" {
		addr, err := netip.ParseAddr(ipAddress)
		if err != nil {
			return nil, errors.New("invalid site IP address")
		}
		listenHost = addr.String()
		if addr.Is6() {
			listenHost = "[" + listenHost + "]"
		}
	}
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	// Redirect-only sites come first, one variant per front server. They need no account,
	// document root or PHP.
	redirectTo := str(payload, "redirectTo")
	if redirectTo != "" && currentStack() == "openlitespeed" {
		if !safeRedirect(redirectTo) {
			return nil, errors.New("invalid redirect target")
		}
		// A RewriteRule substitution reads %N as a back-reference (%20 would break).
		if strings.Contains(redirectTo, "%") {
			return nil, errors.New("on the OpenLiteSpeed web stack a redirect target cannot contain %")
		}
		safe := strings.ReplaceAll(domain, ".", "_")
		if _, err := olsApplySite(olsSite{Domain: domain, User: "nobody", Root: "/var/www/html", Safe: safe, Redirect: redirectTo}, nil); err != nil {
			return nil, err
		}
		apachePath := "/etc/httpd/conf.d/otono-" + safe + ".conf"
		if fileExists(apachePath) && os.Remove(apachePath) == nil {
			_ = reloadHTTPD()
		} // left over from another stack
		return map[string]any{"domain": domain, "redirectTo": redirectTo, "config": filepath.Join(olsVhosts, "otono-"+safe, "vhconf.conf"), "active": true}, nil
	}
	if redirectTo != "" && !nginxFront() {
		if !safeRedirect(redirectTo) {
			return nil, errors.New("invalid redirect target")
		}
		if !webStackSwitching.Load() {
			if err := ensureApache(); err != nil {
				return nil, err
			}
		} // a switch ran it already
		apachePath := "/etc/httpd/conf.d/otono-" + strings.ReplaceAll(domain, ".", "_") + ".conf"
		previous, _ := os.ReadFile(apachePath)
		first := fmt.Sprintf("<VirtualHost *:80>\n    ServerName %s\n    RedirectMatch 301 ^ %s\n</VirtualHost>\n", domain, redirectTo)
		if err := writeApacheSite(apachePath, previous, withApacheTLS(first, domain)); err != nil {
			return nil, err
		}
		return map[string]any{"domain": domain, "redirectTo": redirectTo, "config": apachePath, "active": true}, nil
	}
	if redirectTo != "" {
		if !safeRedirect(redirectTo) {
			return nil, errors.New("invalid redirect target")
		}
		wild := "" // NGINX: "listen 80" is IPv4 only
		if strings.HasPrefix(listenHost, "[") {
			wild = "[::]:"
		}
		config := fmt.Sprintf("server {\n    listen %s80;\n    server_name %s;\n    return 301 %s;\n}\n", wild, domain, redirectTo)
		configPath := filepath.Join("/etc/nginx/conf.d", "otono-"+strings.ReplaceAll(domain, ".", "_")+".conf")
		previous, readErr := os.ReadFile(configPath)
		if err := os.WriteFile(configPath, []byte(config), 0644); err != nil {
			return nil, err
		}
		if out, err := exec.Command("nginx", "-t").CombinedOutput(); err != nil {
			restoreFile(configPath, previous, readErr, 0644)
			return nil, fmt.Errorf("nginx test: %s", strings.TrimSpace(string(out)))
		}
		if err := reloadNginx(); err != nil {
			restoreFile(configPath, previous, readErr, 0644)
			_ = reloadNginx()
			return nil, fmt.Errorf("nginx reload: %w", err)
		}
		return map[string]any{"domain": domain, "redirectTo": redirectTo, "config": configPath, "active": true}, nil
	}
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid account")
	}
	root, err = siteDocRoot(username, root)
	if err != nil {
		return nil, err
	}
	// Resolve the PHP runtime for this engine before anything is written.
	var runtime *phprt.Runtime
	if phpVersion != "" {
		rt, err := phpRuntimeInstalled(phpVersion, phprt.HandlerFor(engine))
		if err != nil {
			return nil, err
		}
		if engine == "lsws" && !lswsVersionOK(phpVersion) {
			return nil, fmt.Errorf("LiteSpeed cannot run PHP %s as the account user (up to 8.5)", phpVersion)
		}
		runtime = &rt
	}
	// LiteSpeed Enterprise serves Apache's vhost for the site: from here the site is an
	// Apache site whose PHP lines are LiteSpeed's (lswsVhostPHP); siteEngine is recorded.
	siteEngine := engine
	lsws := engine == "lsws"
	if lsws {
		engine = "apache"
	}
	if ols && !olsInstalled() {
		return nil, errors.New("OpenLiteSpeed is not installed; install it under PHP stacks first")
	}
	// On OpenLiteSpeed the .htaccess password and deny rules become vhost config
	// (olsVhostConf, ols_access.go); a folder with a rule it cannot express is denied to
	// everyone, and the stack switch refuses such a rule up front (olsStackReady).
	// The user creates the folder, and root then works only through a directory fd opened
	// without following symlinks: the user can swap path components at any time.
	account, err := user.Lookup(username)
	if err != nil {
		return nil, errors.New("invalid account")
	}
	home := filepath.Clean(account.HomeDir)
	if out, err := userRun(username, home, 30*time.Second, "", nil, "/usr/bin/mkdir", "-p", "--", root); err != nil {
		return nil, fmt.Errorf("document root: %s", lastLines(out, 2))
	}
	rootDir, err := openDirNoFollow(home, root)
	if err != nil {
		return nil, fmt.Errorf("document root: %w", err)
	}
	defer rootDir.Close()
	// -P: never follow symlinks inside the tree. Owner only: the group stays, so app
	// folders keep the web server group (webGroupTree). The rw label lets PHP write
	// (uploads, plugin updates, app installers), like a usual shared host.
	for _, args := range [][]string{{"chown", "-R", "-P", username, "/dev/fd/3/."}, {"chmod", "0755", "/dev/fd/3/."}, {"chcon", "-R", "-t", "httpd_sys_rw_content_t", "/dev/fd/3/."}} {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.ExtraFiles = []*os.File{rootDir}
		if out, err := cmd.CombinedOutput(); err != nil && args[0] != "chcon" {
			return nil, fmt.Errorf("document root %s: %s", args[0], strings.TrimSpace(string(out)))
		}
	}
	// PHP temp files and sessions go to the account's own ~/tmp, not the shared /tmp:
	// a script another account drops in /tmp must be outside every pool's open_basedir.
	tmpDir := filepath.Join(home, "tmp")
	if out, err := userRun(username, home, 30*time.Second, "", nil, "/usr/bin/mkdir", "-p", "-m", "0750", "--", tmpDir); err != nil {
		return nil, fmt.Errorf("tmp folder: %s", lastLines(out, 2))
	}
	tmpFd, err := openDirNoFollow(home, tmpDir)
	if err != nil {
		return nil, fmt.Errorf("tmp folder: %w", err)
	}
	labelTmp := exec.Command("chcon", "-t", "httpd_sys_rw_content_t", "/dev/fd/3/.")
	labelTmp.ExtraFiles = []*os.File{tmpFd}
	_ = labelTmp.Run()
	tmpFd.Close()

	safe := strings.ReplaceAll(domain, ".", "_")
	// poolKey names the site's PHP-FPM pool and socket: one pool per site, run as the account user.
	poolKey := username + "-" + safe
	poolSocket := ""
	keepPool := "" // the pool this site runs on after the change; others are removed
	phpBlock := ""
	// Entry processes from the package: PHP workers per site.
	children := intValue(payload, "entryProcesses", 10)
	if children < 1 || children > 200 {
		children = 10
	}
	if ols {
		// Per-site extensions: the vhost's own lsphp starts with the site's php.d
		// (olsVhostConf adds PHP_INI_SCAN_DIR when the folder exists).
		scanExisted := fileExists(olsScanDir(safe))
		if runtime != nil {
			_, on, off, err := phpSitePool(payload, *runtime, username, domain, home, root, tmpDir, olsScanDir(safe))
			if err != nil {
				return nil, err
			}
			if err := olsWriteScanDir(safe, *runtime, on, off); err != nil {
				return nil, err
			}
		} else {
			_ = os.RemoveAll(olsScanRoot(safe))
		}
		undo, err := olsApplySite(olsSite{Domain: domain, User: username, Root: root, Safe: safe, Children: children}, runtime)
		if err != nil {
			if !scanExisted {
				_ = os.RemoveAll(olsScanRoot(safe))
			}
			return nil, err
		}
		undos = append(undos, undo)
	} else if lsws {
		// No PHP-FPM pool: lsphp per vhost. Per-site extensions are not loaded (one php.ini
		// per lsphp version); the options become php_admin_value lines.
		opts := phpSiteOpts{}
		if runtime != nil {
			opts, _, _, _ = phpSitePool(payload, *runtime, username, domain, home, root, tmpDir, "")
			opts = phptraceLSOpts(poolKey, opts) // a running PHP trace (phptrace.go)
		}
		phpBlock = lswsVhostPHP(username, runtime, opts, tmpDir)
	} else if runtime != nil {
		// Per-site PHP options and extensions from the account PHP selector (php_site.go).
		rt := *runtime
		own := siteFPM(poolKey, rt)
		opts, on, off, err := phpSitePool(payload, rt, username, domain, home, root, tmpDir, own.scanDir())
		if err != nil {
			return nil, err
		}
		// The pool runs in the account's own PHP-FPM master, or in the site's own master
		// when its extensions differ from the server's (fpm_account.go).
		master, sockKey := accountFPM{user: username, rt: rt}, poolKey
		if len(on)+len(off) > 0 {
			// Its own socket name, so both masters can serve the site while the vhost moves
			// from one to the other (a master unlinks the socket of a pool it drops). Upper
			// case never occurs in a pool key (domains are lower case).
			master, sockKey = own, poolKey+"-OWN"
		}
		poolSocket = rt.Socket(sockKey)
		poolPath := master.poolPath(poolKey)
		// Locked before the pool text is built: it reads the trace state, which phptrace.*
		// changes under the same lock.
		unlockFPM := fpmUserLock(username)
		pool := fmt.Sprintf(`[otono-%s]
user = %s
group = %s
listen = %s
listen.owner = nginx
listen.group = nginx
listen.mode = 0660
pm = ondemand
pm.max_children = %d
pm.process_idle_timeout = 10s
php_admin_value[open_basedir] = %s
php_admin_value[upload_tmp_dir] = %s
php_admin_value[sys_temp_dir] = %s
php_admin_value[session.save_path] = %s
php_value[log_errors] = On
php_value[error_log] = %s
env[TMPDIR] = %s
%s`, poolKey, username, username, poolSocket, children, phptraceBasedir(poolKey, opts.Basedir), tmpDir, tmpDir, opts.SessionPath, opts.ErrorLog, tmpDir, opts.fpmLines()+phptraceLines(poolKey, home))
		previous, readErr := os.ReadFile(poolPath)
		prevChoices, choicesErr := os.ReadFile(own.choicesPath())
		if master.site != "" {
			if err := os.MkdirAll(master.dir(), 0750); err != nil {
				unlockFPM()
				return nil, err
			}
			if err := writeExtChoices(master.choicesPath(), on, off); err != nil {
				if readErr != nil {
					master.drop()
				}
				unlockFPM()
				return nil, err
			}
		}
		scanChanged, err := master.setup()
		if err != nil {
			if readErr != nil {
				_ = os.Remove(poolPath)
				_ = master.apply(false) // a new site master without its pool: drop what setup wrote
			}
			unlockFPM()
			return nil, err
		}
		// restore puts the pool (and a site master's choices) back as they were; a master
		// left without a pool stops.
		restore := func() {
			if master.site != "" && choicesErr == nil {
				_ = os.WriteFile(master.choicesPath(), prevChoices, 0640)
				_, _ = master.setup()
			}
			if readErr == nil {
				_ = os.WriteFile(poolPath, previous, 0640)
				_ = master.apply(master.site != "")
				return
			}
			_ = os.Remove(poolPath)
			_ = master.apply(false)
		}
		if err := writeFileAtomic(poolPath, []byte(pool), 0640); err != nil {
			restore()
			unlockFPM()
			return nil, err
		}
		if err := master.test(); err != nil {
			restore()
			unlockFPM()
			return nil, err
		}
		// This site's pool on the same version's shared master (set up before the account
		// masters) goes first when the account master takes the same socket name.
		undoShared, handed := func() {}, false
		if sockKey == poolKey {
			if undoShared, handed, err = dropSharedPools([]string{poolKey}, rt); err != nil {
				restore()
				unlockFPM()
				return nil, err
			}
		}
		// handBack returns the site to the shared master it was on: the account master
		// must have let go of the socket before the shared one serves the name again.
		handBack := func() {
			if handed {
				waitSocketsGone([]string{poolSocket})
				undoShared()
			}
		}
		// A site master restarts for a new php.d: a reload keeps the loaded extensions.
		if err := master.apply(scanChanged); err != nil {
			restore()
			handBack()
			unlockFPM()
			return nil, err
		}
		unlockFPM()
		undos = append(undos, func() {
			defer fpmUserLock(username)()
			restore()
			handBack()
		})
		keepPool = poolPath
		phpBlock = fmt.Sprintf("    location ~ \\.php$ {\n        include fastcgi_params;\n        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n        fastcgi_pass unix:%s;\n    }\n", poolSocket)
	}
	configPath := "/etc/nginx/conf.d/otono-" + safe + ".conf"
	wild := "" // NGINX: "listen 80" is IPv4 only, so an IPv6 site IP listens on [::]
	if strings.HasPrefix(listenHost, "[") {
		wild = "[::]:"
	}
	listen := wild + "80"
	// Web server config for the engine. ModSecurity and the NGINX cache are per-site options.
	wafEnabled, _ := payload["wafEnabled"].(bool)
	wafMode := str(payload, "wafMode")
	wafDirective := "SecRuleEngine Off"
	if wafEnabled {
		wafDirective = "SecRuleEngine On"
		if wafMode == "detection" {
			wafDirective = "SecRuleEngine DetectionOnly"
		}
	}
	apachePath := "/etc/httpd/conf.d/otono-" + safe + ".conf"
	apacheVhost := ""
	var config string
	cacheEnabled, _ := payload["cacheEnabled"].(bool)
	cacheTTL := intValue(payload, "cacheTTL", 600)
	if cacheTTL < 30 {
		cacheTTL = 600
	}
	if cacheTTL > 86400 {
		cacheTTL = 86400
	}
	cacheZone := "otono_" + safe
	cachePrelude := ""
	cacheDirectives := ""
	if cacheEnabled && nginxFront() && (engine == "apache" || engine == "openlitespeed" || engine == "litespeed") {
		cachePath := "/var/cache/nginx/otono/" + safe
		_ = os.MkdirAll(cachePath, 0750)
		_ = exec.Command("chown", "root:nginx", "/var/cache/nginx").Run()
		_ = os.Chmod("/var/cache/nginx", 0750)
		_ = exec.Command("chown", "-R", "nginx:nginx", "/var/cache/nginx/otono").Run()
		cachePrelude = fmt.Sprintf("proxy_cache_path %s levels=1:2 keys_zone=%s:20m inactive=60m max_size=1g;\n", cachePath, cacheZone)
		cacheDirectives = fmt.Sprintf("        proxy_cache %s;\n        proxy_cache_key \"$scheme$request_method$host$request_uri\";\n        proxy_cache_valid 200 301 302 %ds;\n        proxy_cache_bypass $http_cache_control;\n        add_header X-Otono-Cache $upstream_cache_status;\n", cacheZone, cacheTTL)
	}
	ws, err := siteWebSettings(payload, engine, root)
	if err != nil {
		return nil, err
	}
	// Previous web configs are put back if the new ones fail, so a working site stays up.
	previousNginx, nginxErr := os.ReadFile(configPath)
	previousApache, apacheErr := os.ReadFile(apachePath)
	restoreApache := func() {
		if apacheErr == nil { // ensureApache below may unbind it (apacheBoundRE): never back to an address
			_ = os.WriteFile(apachePath, []byte(unbindApacheConf(string(previousApache))), 0644)
		} else {
			_ = os.Remove(apachePath)
		}
	}
	if engine == "apache" {
		if !webStackSwitching.Load() {
			if err := ensureApache(); err != nil {
				return nil, err
			}
		} // a switch ran it already
		phpHandler := ""
		if poolSocket != "" {
			phpHandler = "    <FilesMatch \\.php$>\n        SetHandler \"proxy:unix:" + poolSocket + "|fcgi://localhost\"\n    </FilesMatch>\n"
		}
		if lsws {
			phpHandler = phpBlock
		}
		// .htaccess keeps rewrites, auth, headers and types, but Options= leaves out ExecCGI
		// and Includes: CGI and SSI exec would run as apache, which reads every app folder.
		// FileInfo is replaced by AllowOverrideList without ProxyFCGISetEnvIf (an .htaccess
		// <If> would merge after any vhost section): only the vhost sets FastCGI params, and
		// its unset drops PHP_ADMIN_VALUE / PHP_VALUE however SetEnv or RewriteRule [E=] set
		// them. Those would lift open_basedir in any pool a RewriteRule [H=] points at.
		// FastCGI is tied to this site's own pool: a request whose handler is another socket
		// (SetHandler, [H=]) or a RewriteRule [P] (handler proxy-server, script path taken from
		// the rule, symlinks unchecked) gets a script name no pool can open.
		// RewriteEngine On in <Directory> is inherited by every .htaccess below it, as on
		// cPanel and OpenLiteSpeed (rewrite enable 1): imported .htaccess rules without their
		// own RewriteEngine line still run. An .htaccess can still say RewriteEngine Off.
		ownHandler := "none"
		if poolSocket != "" {
			ownHandler = "proxy:unix:" + poolSocket + "|fcgi://localhost"
		}
		apacheVhost = fmt.Sprintf(`<VirtualHost 127.0.0.1:8008>
    ServerName %s
    DocumentRoot %s
    DirectoryIndex index.php index.html index.htm
    <Directory %s>
        Options -Indexes +SymLinksIfOwnerMatch
        AllowOverride AuthConfig Indexes Limit Options=%s
        AllowOverrideList %s
        RewriteEngine On
        Require all granted
    </Directory>
    ProxyFCGISetEnvIf "true" !PHP_ADMIN_VALUE
    ProxyFCGISetEnvIf "true" !PHP_VALUE
    ProxyFCGISetEnvIf "!(reqenv('SCRIPT_FILENAME') -strmatch 'proxy:fcgi://localhost%%{DOCUMENT_ROOT}/*' || reqenv('SCRIPT_FILENAME') -strmatch '%%{DOCUMENT_ROOT}/*') || reqenv('SCRIPT_FILENAME') =~ m#/[.][.]?(/|$)#" SCRIPT_FILENAME "/otono-refused"
    ProxyFCGISetEnvIf "%%{HANDLER} != '%s'" SCRIPT_FILENAME "/otono-refused"
    <FilesMatch "\.(cgi|pl)$">
        Require all denied
    </FilesMatch>
    <Files "error_log">
        Require all denied
    </Files>
%s    <IfModule security2_module>
        %s
    </IfModule>
%s    ErrorLog /var/log/httpd/otono-%s-error.log
    CustomLog /var/log/httpd/otono-%s-access.log combined
</VirtualHost>
`, domain, root, root, htaccessOptions(), htaccessDirectives, ownHandler, phpHandler, wafDirective, ws.apache, safe, safe)
		if lsws {
			// LiteSpeed ignores AllowOverrideList and the Options= list of AllowOverride (an
			// .htaccess could turn on CGI and SSI exec), and FastCGI params do not apply to
			// lsphp, whose limits are php_admin_value. FileInfo without Options instead.
			apacheVhost = lswsVhostDirectory(apacheVhost)
			if err := lswsVhostSafe(apacheVhost); err != nil {
				return nil, err
			}
		}
		// otonocombined (00-otono-stack.conf) logs the client address, also behind NGINX.
		apacheVhost = strings.Replace(apacheVhost, "-access.log combined\n", "-access.log otonocombined\n", 1)
		if !nginxFront() {
			apacheVhost = apacheDirect(apacheVhost, domain)
		}
		if err := os.WriteFile(apachePath, []byte(apacheVhost), 0644); err != nil {
			return nil, err
		}
		if out, err := exec.Command("httpd", "-t").CombinedOutput(); err != nil {
			restoreApache()
			return nil, fmt.Errorf("httpd test: %s", strings.TrimSpace(string(out)))
		}
		config = cachePrelude + fmt.Sprintf("server {\n    listen %s;\n    server_name %s;\n    location / {\n%s        proxy_pass http://127.0.0.1:8008;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $remote_addr;\n        proxy_set_header X-Forwarded-Proto $scheme;\n    }\n    location ~ /\\.(?!well-known) { deny all; }\n}\n", listen, domain, cacheDirectives)
	} else if engine == "openlitespeed" || engine == "litespeed" {
		// The site's OpenLiteSpeed vhost refuses requests without this secret (see olsProxySecret).
		proxySecret, err := olsProxySecret(domain)
		if err != nil {
			return nil, err
		}
		config = cachePrelude + fmt.Sprintf("server {\n    listen %s;\n    server_name %s;\n    location / {\n%s        proxy_pass http://127.0.0.1:8088;\n        proxy_set_header Host $host;\n        proxy_set_header X-Otono-Proxy %s;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $remote_addr;\n        proxy_set_header X-Forwarded-Proto $scheme;\n    }\n    location ~ /\\.(?!well-known) { deny all; }\n}\n", listen, domain, cacheDirectives, proxySecret)
	} else {
		config = fmt.Sprintf("server {\n    listen %s;\n    server_name %s;\n    root %s;\n    disable_symlinks if_not_owner from=%s;\n    index index.php index.html index.htm;\n    location / { try_files $uri $uri/ /index.php?$query_string; }\n%s    location ~ /\\.(?!well-known) { deny all; }\n    location ~ (^|/)error_log$ { deny all; }\n}\n", listen, domain, root, symlinkBase(root), phpBlock)
	}
	if nginxFront() { // with the Apache stack the Apache config above is the whole site
		certPath := filepath.Join("/etc/otono/ssl", domain+".crt")
		keyPath := filepath.Join("/etc/otono/ssl", domain+".key")
		if _, certErr := os.Stat(certPath); certErr == nil {
			if _, keyErr := os.Stat(keyPath); keyErr == nil {
				config = strings.Replace(config, "    listen "+listen+";", fmt.Sprintf("    listen %s;\n    listen %s443 ssl;\n    ssl_certificate %s;\n    ssl_certificate_key %s;", listen, wild, certPath, keyPath), 1)
			}
		}
		config = withWebdisk(ws.apply(config), username)
		// May hold the OpenLiteSpeed proxy secret; only the root master reads it. Narrow an
		// existing file before the secret is written into it.
		_ = os.Chmod(configPath, 0600)
		if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
			return nil, err
		}
		if out, err := exec.Command("nginx", "-t").CombinedOutput(); err != nil {
			restoreFile(configPath, previousNginx, nginxErr, 0600)
			if engine == "apache" {
				restoreApache()
			}
			return nil, fmt.Errorf("nginx test: %s", strings.TrimSpace(string(out)))
		}
		if err := reloadNginx(); err != nil {
			// The undos remove the new PHP pool, so the file that names it must go too.
			restoreFile(configPath, previousNginx, nginxErr, 0600)
			if engine == "apache" {
				restoreApache()
			}
			_ = reloadNginx()
			return nil, fmt.Errorf("nginx reload: %w", err)
		}
	}
	if engine != "apache" && apacheErr == nil {
		_ = os.Remove(apachePath)
	} // left over from a previous engine
	logMark := lswsLogSize()
	if engine == "apache" || apacheErr == nil {
		if err := reloadHTTPD(); err != nil {
			return nil, fmt.Errorf("httpd reload: %w", err)
		}
	}
	if lsws && !webStackSwitching.Load() && serviceActive(olsUnit) {
		// LiteSpeed sends PHP source when a handler is missing, and a licence error page
		// for a domain over the limit: check before keeping the vhost.
		err := lswsProbe(domain, listenHost)
		if limit := lswsLimitHit(logMark); err == nil && limit != "" {
			err = fmt.Errorf("LiteSpeed's licence does not cover another domain (%s)", limit)
		}
		if err != nil {
			restoreApache()
			_ = reloadHTTPD()
			return nil, err
		}
	}
	undos = nil // the web servers now point at the new setup; it is no longer undone
	// The site now runs on its new stack: drop pools on other PHP versions and any
	// OpenLiteSpeed vhost from a previous engine.
	removeSitePools(poolKey, keepPool)
	if !ols {
		olsRemoveSites(func(site olsSite) bool { return site.Domain == domain })
	}
	if err := layout.Default().WriteDomain(username, domain, root, phpVersion, siteEngine); err != nil {
		return nil, fmt.Errorf("write site layout: %w", err)
	}
	return map[string]any{"domain": domain, "documentRoot": root, "phpVersion": phpVersion, "engine": siteEngine, "config": configPath, "active": true}, nil
}

// siteRootRE: a document root goes into config files unquoted, so only plain path characters.
var siteRootRE = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)

// siteDocRoot ties a document root to the account: it must lie inside the user's home
// once symlinks in its existing part are resolved, and use only plain path characters.
func siteDocRoot(username, root string) (string, error) {
	account, err := user.Lookup(username)
	if err != nil {
		return "", errors.New("invalid account")
	}
	home := filepath.Clean(account.HomeDir)
	root = filepath.Clean(root)
	if !siteRootRE.MatchString(root) || !strings.HasPrefix(root, home+"/") {
		return "", errors.New("document root is outside the account home")
	}
	realHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		return "", fmt.Errorf("account home: %w", err)
	}
	existing := root
	for !fileExists(existing) && existing != home {
		existing = filepath.Dir(existing)
	}
	real, err := filepath.EvalSymlinks(existing)
	if err != nil || (real != realHome && !strings.HasPrefix(real, realHome+"/")) {
		return "", errors.New("document root leaves the account home through a symlink")
	}
	return root, nil
}

// safeRedirect accepts an absolute http(s) URL with nothing NGINX could read as syntax.
func safeRedirect(raw string) bool {
	if len(raw) > 2000 || strings.ContainsAny(raw, " \t\r\n;{}'\"$\\`") {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// quoteTXT quotes a TXT value for a zone file, split into strings of at most 255 bytes.
func quoteTXT(value string) string {
	escape := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	parts := []string{}
	for len(value) > 255 { // cut first: a cut inside an escape would open the string
		parts = append(parts, `"`+escape.Replace(value[:255])+`"`)
		value = value[255:]
	}
	parts = append(parts, `"`+escape.Replace(value)+`"`)
	return strings.Join(parts, " ")
}

// databaseIdent accepts a database or user name: a-z first, then a-z, 0-9 or _, 3 to 64 long.
func databaseIdent(value string) bool {
	if len(value) < 3 || len(value) > 64 || !(value[0] >= 'a' && value[0] <= 'z') {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '_' {
			return false
		}
	}
	return true
}

// databaseRemoteHosts returns the valid entries of payload remoteHosts; others are dropped.
func databaseRemoteHosts(payload map[string]any) []string {
	hosts := []string{}
	raw, _ := payload["remoteHosts"].([]any)
	for _, value := range raw {
		host := strings.TrimSpace(fmt.Sprint(value))
		if databaseHost(host) {
			hosts = append(hosts, host)
		}
	}
	return hosts
}

// databaseHost accepts a MySQL host pattern. It has no quote characters, so it is safe in '...'.
func databaseHost(value string) bool {
	if value == "%" {
		return true
	}
	if len(value) < 1 || len(value) > 255 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '.' && r != '-' && r != '_' && r != ':' && r != '%' {
			return false
		}
	}
	return true
}

// databaseCreate makes a database and its user. Names and password are checked first,
// because they are put into the SQL text.
func databaseCreate(payload map[string]any) (map[string]any, error) {
	name := str(payload, "name")
	username := str(payload, "username")
	password := str(payload, "password")
	engine := str(payload, "engine")
	if engine == "" {
		engine = "mariadb"
	}
	charset := str(payload, "charset")
	if charset == "" {
		charset = "utf8mb4"
	}
	if !databaseIdent(name) || !databaseIdent(username) {
		return nil, errors.New("invalid database or username")
	}
	if len(password) < 12 || strings.ContainsAny(password, "\r\n'\\") {
		return nil, errors.New("invalid database password")
	}
	if charset != "utf8mb4" && charset != "utf8" && charset != "latin1" {
		return nil, errors.New("unsupported charset")
	}
	hosts := append([]string{"localhost"}, databaseRemoteHosts(payload)...)
	if engine == "postgres" || engine == "postgresql" {
		for _, statement := range []string{
			fmt.Sprintf("CREATE ROLE \"%s\" LOGIN PASSWORD '%s'", username, password),
			fmt.Sprintf("CREATE DATABASE \"%s\" OWNER \"%s\"", name, username),
		} {
			if out, err := exec.Command("runuser", "-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1", "-c", statement).CombinedOutput(); err != nil {
				return nil, fmt.Errorf("postgresql: %s", strings.TrimSpace(string(out)))
			}
		}
		return map[string]any{"name": name, "username": username, "engine": "postgres", "created": true}, nil
	}
	var statements []string
	statements = append(statements, fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET %s COLLATE %s_unicode_ci;", name, charset, charset))
	for _, host := range hosts {
		statements = append(statements,
			fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'%s' IDENTIFIED BY '%s';", username, host, password),
			fmt.Sprintf("GRANT ALL PRIVILEGES ON %s TO '%s'@'%s';", grantDB(name), username, host))
	}
	statements = append(statements, "FLUSH PRIVILEGES;")
	if out, err := exec.Command("mysql", "-uroot", "-e", strings.Join(statements, " ")).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("mysql: %s", strings.TrimSpace(string(out)))
	}
	return map[string]any{"name": name, "username": username, "engine": "mariadb", "charset": charset, "remoteHosts": hosts, "created": true}, nil
}

// databaseDelete drops a database and its user.
func databaseDelete(payload map[string]any) (map[string]any, error) {
	name := str(payload, "name")
	username := str(payload, "username")
	engine := str(payload, "engine")
	if !databaseIdent(name) || !databaseIdent(username) {
		return nil, errors.New("invalid database or username")
	}
	if engine == "postgres" || engine == "postgresql" {
		for _, statement := range []string{
			fmt.Sprintf("DROP DATABASE IF EXISTS \"%s\"", name),
			fmt.Sprintf("DROP ROLE IF EXISTS \"%s\"", username),
		} {
			if out, err := exec.Command("runuser", "-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1", "-c", statement).CombinedOutput(); err != nil {
				return nil, fmt.Errorf("postgresql: %s", strings.TrimSpace(string(out)))
			}
		}
		return map[string]any{"name": name, "engine": "postgres", "deleted": true}, nil
	}
	hosts := append([]string{"localhost"}, databaseRemoteHosts(payload)...)
	var statements []string
	// A user with grants on other databases too (a cPanel import, migration_cpanel.go) stays
	// for them; its grants here go with the database. mysql.db keeps "_" escaped as "\_".
	escaped := strings.ReplaceAll(name, "_", `\\_`)
	others, err := exec.Command("mysql", "-uroot", "-N", "-e", fmt.Sprintf("SELECT COUNT(*) FROM mysql.db WHERE User='%s' AND Db NOT IN ('%s','%s')", username, name, escaped)).Output()
	shared := err == nil && strings.TrimSpace(string(others)) != "0"
	for _, host := range hosts {
		if !shared {
			statements = append(statements, fmt.Sprintf("DROP USER IF EXISTS '%s'@'%s';", username, host))
		}
	}
	statements = append(statements, fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;", name), "FLUSH PRIVILEGES;")
	if out, err := exec.Command("mysql", "-uroot", "-e", strings.Join(statements, " ")).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("mysql: %s", strings.TrimSpace(string(out)))
	}
	return map[string]any{"name": name, "engine": "mariadb", "deleted": true}, nil
}

// databasePassword sets a new password for a database user on every host it has.
func databasePassword(payload map[string]any) (map[string]any, error) {
	name := str(payload, "name")
	username := str(payload, "username")
	password := str(payload, "password")
	engine := str(payload, "engine")
	if !databaseIdent(name) || !databaseIdent(username) || len(password) < 12 || strings.ContainsAny(password, "\r\n'\\") {
		return nil, errors.New("invalid database password request")
	}
	if engine == "postgres" || engine == "postgresql" {
		sql := fmt.Sprintf("ALTER ROLE \"%s\" WITH PASSWORD '%s';", username, password)
		if out, err := exec.Command("runuser", "-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1", "-c", sql).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("postgresql: %s", strings.TrimSpace(string(out)))
		}
		return map[string]any{"passwordChanged": true}, nil
	}
	hosts := append([]string{"localhost"}, databaseRemoteHosts(payload)...)
	var statements []string
	for _, host := range hosts {
		statements = append(statements, fmt.Sprintf("ALTER USER '%s'@'%s' IDENTIFIED BY '%s';", username, host, password))
	}
	statements = append(statements, "FLUSH PRIVILEGES;")
	if out, err := exec.Command("mysql", "-uroot", "-e", strings.Join(statements, " ")).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("mysql: %s", strings.TrimSpace(string(out)))
	}
	return map[string]any{"passwordChanged": true}, nil
}

// databaseRemote replaces the remote hosts a MariaDB user may connect from: the old
// non-local entries are dropped and the new list is created.
func databaseRemote(payload map[string]any) (map[string]any, error) {
	name := str(payload, "name")
	username := str(payload, "username")
	password := str(payload, "password")
	engine := str(payload, "engine")
	if engine == "postgres" || engine == "postgresql" {
		return nil, errors.New("PostgreSQL remote access requires pg_hba configuration")
	}
	if !databaseIdent(name) || !databaseIdent(username) || len(password) < 12 || strings.ContainsAny(password, "\r\n'\\") {
		return nil, errors.New("invalid database request")
	}
	hosts := databaseRemoteHosts(payload)
	var statements []string
	if out, err := exec.Command("mysql", "-uroot", "-N", "-e", fmt.Sprintf("SELECT Host FROM mysql.user WHERE User='%s' AND Host<>'localhost'", username)).CombinedOutput(); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			host := strings.TrimSpace(line)
			if host != "" {
				statements = append(statements, fmt.Sprintf("DROP USER IF EXISTS '%s'@'%s';", username, host))
			}
		}
	}
	for _, host := range append([]string{"localhost"}, hosts...) {
		statements = append(statements,
			fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'%s' IDENTIFIED BY '%s';", username, host, password),
			fmt.Sprintf("GRANT ALL PRIVILEGES ON %s TO '%s'@'%s';", grantDB(name), username, host))
	}
	statements = append(statements, "FLUSH PRIVILEGES;")
	if out, err := exec.Command("mysql", "-uroot", "-e", strings.Join(statements, " ")).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("mysql: %s", strings.TrimSpace(string(out)))
	}
	return map[string]any{"remoteHosts": hosts}, nil
}

// databaseRemoteService makes MariaDB listen on all addresses (or loopback only) and sets the firewall.
func databaseRemoteService(payload map[string]any) (map[string]any, error) {
	enabled, _ := payload["enabled"].(bool)
	configPath := "/etc/my.cnf.d/otono-remote.cnf"
	if enabled {
		if err := os.WriteFile(configPath, []byte("[mysqld]\nbind-address = 0.0.0.0\n"), 0644); err != nil {
			return nil, err
		}
		_ = os.Chmod(configPath, 0644)
		_ = firewallOpen("3306/tcp", true)
	} else {
		if err := os.WriteFile(configPath, []byte("[mysqld]\nbind-address = 127.0.0.1\n"), 0644); err != nil {
			return nil, err
		}
		_ = os.Chmod(configPath, 0644)
		_ = firewallOpen("3306/tcp", false)
	}
	if out, err := exec.Command("systemctl", "restart", "mariadb").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("mariadb restart: %s", strings.TrimSpace(string(out)))
	}
	return map[string]any{"enabled": enabled}, nil
}

// databaseStats returns the size in MB of each named database.
func databaseStats(payload map[string]any) (map[string]any, error) {
	raw, _ := json.Marshal(payload["databases"])
	var databases []map[string]any
	if err := json.Unmarshal(raw, &databases); err != nil {
		return nil, err
	}
	sizes := map[string]float64{}
	var mysqlNames []string
	for _, db := range databases {
		name := fmt.Sprint(db["name"])
		engine := fmt.Sprint(db["engine"])
		if !databaseIdent(name) {
			continue
		}
		if engine == "postgres" || engine == "postgresql" {
			if out, err := exec.Command("runuser", "-u", "postgres", "--", "psql", "-tAc", fmt.Sprintf("SELECT pg_database_size('%s')", name)).Output(); err == nil {
				var bytes int64
				fmt.Sscan(strings.TrimSpace(string(out)), &bytes)
				sizes[name] = float64(bytes) / 1024 / 1024
			}
		} else {
			mysqlNames = append(mysqlNames, "'"+name+"'")
		}
	}
	if len(mysqlNames) > 0 {
		query := fmt.Sprintf("SELECT table_schema, ROUND(SUM(data_length+index_length)/1024/1024,2) FROM information_schema.tables WHERE table_schema IN (%s) GROUP BY table_schema", strings.Join(mysqlNames, ","))
		if out, err := exec.Command("mysql", "-uroot", "-N", "-e", query).Output(); err == nil {
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				parts := strings.SplitN(line, "\t", 2)
				if len(parts) != 2 {
					continue
				}
				var size float64
				fmt.Sscan(parts[1], &size)
				sizes[parts[0]] = size
			}
		}
	}
	return map[string]any{"sizes": sizes}, nil
}

// dnsRecord is one record of a zone as the panel sends it.
type dnsRecord struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Content  string `json:"content"`
	TTL      int    `json:"ttl"`
	Priority int    `json:"priority"`
}

// dnsApply writes a zone file from the panel's records, checks it with named-checkzone,
// rebuilds the zone's lines in the include file and reloads named.
func dnsApply(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	primaryNS := str(payload, "primaryNs")
	adminEmail := str(payload, "adminEmail")
	if !domainRE.MatchString(domain) || !domainRE.MatchString(strings.TrimSuffix(primaryNS, ".")) {
		return nil, errors.New("invalid DNS domain or nameserver")
	}
	if strings.ContainsAny(adminEmail, "\r\n") || !strings.Contains(adminEmail, "@") {
		return nil, errors.New("invalid DNS admin email")
	}
	// Reverse zones are server zones (the admin's Reverse DNS page); an account zone
	// may not take one over, and only they may hold PTR records.
	reverse, _ := payload["reverse"].(bool)
	if reverse != strings.HasSuffix(domain, ".arpa") {
		return nil, errors.New("reverse zones are managed by the server only")
	}
	rawRecords, _ := json.Marshal(payload["records"])
	var records []dnsRecord
	if err := json.Unmarshal(rawRecords, &records); err != nil {
		return nil, errors.New("invalid DNS records")
	}
	serial := intValue(payload, "serial", 1)
	dnssecEnabled, _ := payload["dnssec"].(bool)
	ddnsKeyName := str(payload, "ddnsKeyName")
	ddnsSecret := str(payload, "ddnsSecret")
	safeDomain := strings.ReplaceAll(domain, ".", "_")
	if ddnsKeyName != "" || ddnsSecret != "" {
		// Lower case, as the zone-include parsers expect; TSIG names ignore case.
		ddnsKeyName = strings.ToLower(ddnsKeyName)
		if ddnsKeyName != "otono-"+safeDomain || !ddnsSecretRE.MatchString(ddnsSecret) {
			return nil, errors.New("invalid DDNS key")
		}
	}
	zonesConfMu.Lock()
	defer zonesConfMu.Unlock()
	if err := os.MkdirAll(zoneDir, 0750); err != nil {
		return nil, err
	}
	_ = os.Chmod(zoneDir, 0750)
	_ = exec.Command("chown", "root:named", zoneDir).Run()
	// Group named may write here: it keeps journals and signed copies next to the zone files.
	_ = os.Chmod(zoneDir, 0770)
	zonePath := filepath.Join(zoneDir, domain+".zone")
	var zone strings.Builder
	fmt.Fprintf(&zone, "$TTL 14400\n@ IN SOA %s. %s. (\n  %d\n  3600\n  900\n  604800\n  300\n)\n", strings.TrimSuffix(primaryNS, "."), strings.ReplaceAll(adminEmail, "@", "."), serial)
	for _, record := range records {
		typ := strings.ToUpper(record.Type)
		if !map[string]bool{"A": true, "AAAA": true, "CNAME": true, "MX": true, "NS": true, "TXT": true, "SRV": true, "CAA": true, "PTR": reverse}[typ] {
			return nil, fmt.Errorf("unsupported DNS type %s", typ)
		}
		if strings.ContainsAny(record.Name, "\r\n") || strings.ContainsAny(record.Content, "\r\n") {
			return nil, errors.New("DNS record contains a newline")
		}
		// A name such as "$INCLUDE /x" would be a zone-file directive read by named as root.
		if !dnsRecordNameRE.MatchString(strings.ToLower(record.Name)) {
			return nil, fmt.Errorf("invalid DNS record name %q", record.Name)
		}
		content := record.Content
		if typ == "TXT" {
			content = quoteTXT(content)
		}
		if typ == "CNAME" || typ == "NS" || typ == "MX" || typ == "PTR" {
			if !strings.HasSuffix(content, ".") {
				content += "."
			}
		}
		ttl := record.TTL
		if ttl <= 0 {
			ttl = 14400 // store.DefaultDNSTTL
		}
		if typ == "MX" {
			fmt.Fprintf(&zone, "%s %d IN MX %d %s\n", record.Name, ttl, record.Priority, content)
		} else {
			fmt.Fprintf(&zone, "%s %d IN %s %s\n", record.Name, ttl, typ, content)
		}
	}
	temporary := zonePath + ".tmp"
	if err := os.WriteFile(temporary, []byte(zone.String()), 0640); err != nil {
		return nil, err
	}
	if out, err := exec.Command("named-checkzone", domain, temporary).CombinedOutput(); err != nil {
		_ = os.MkdirAll("/var/lib/otono-agent", 0700)
		failed := "/var/lib/otono-agent/zone-" + safeDomain + ".failed"
		_ = os.WriteFile(failed, []byte(zone.String()), 0600)
		_ = os.Remove(temporary)
		return nil, fmt.Errorf("named-checkzone: %s (saved %s)", strings.TrimSpace(string(out)), failed)
	}
	if err := os.Rename(temporary, zonePath); err != nil {
		return nil, err
	}
	// A dynamic-update journal can no longer be applied after replacing the
	// master file; remove it so BIND loads the new zone instead of failing with
	// "journal out of sync with zone".
	_ = os.Remove(zonePath + ".jnl")
	_ = os.Remove(zonePath + ".signed.jnl")
	_ = os.Chmod(zonePath, 0640)
	_ = exec.Command("chown", "root:named", zonePath).Run()
	_ = exec.Command("chcon", "-t", "named_zone_t", zonePath).Run()

	existing, err := os.ReadFile(zonesConfPath)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	var kept []string
	for _, lineExisting := range strings.Split(string(existing), "\n") {
		// The rebuilt zone line has no ACME grant, so its key goes too.
		if strings.Contains(lineExisting, "zone \""+domain+"\"") || strings.Contains(lineExisting, "\"otono-"+safeDomain+"\"") || strings.HasPrefix(strings.TrimSpace(lineExisting), acmeKeyLine(domain)) {
			continue
		}
		if strings.TrimSpace(lineExisting) != "" {
			kept = append(kept, lineExisting)
		}
	}
	if ddnsKeyName != "" && ddnsSecret != "" {
		kept = append(kept, fmt.Sprintf("key \"%s\" { algorithm hmac-sha256; secret \"%s\"; };", ddnsKeyName, ddnsSecret))
	}
	zoneOptions := ""
	if dnssecEnabled {
		zoneOptions += " dnssec-policy default; inline-signing yes; key-directory \"/var/named/otono\";"
	}
	if ddnsKeyName != "" && ddnsSecret != "" {
		zoneOptions += fmt.Sprintf(" allow-update { key \"%s\"; };", ddnsKeyName)
	}
	kept = append(kept, fmt.Sprintf("zone \"%s\" { type master; file \"%s\";%s };", domain, zonePath, zoneOptions))
	if len(existing) == 0 {
		if err := writeZonesConf(nil); err != nil {
			return nil, err
		}
	}
	mainConfig, _ := os.ReadFile("/etc/named.conf")
	if !strings.Contains(string(mainConfig), "otono-zones.conf") {
		if err := os.WriteFile("/etc/named.conf", append(mainConfig, []byte("\ninclude \"/etc/named/otono-zones.conf\";\n")...), 0644); err != nil {
			return nil, err
		}
		_ = exec.Command("chcon", "-t", "named_conf_t", "/etc/named.conf").Run()
	}
	if err := commitZonesConf([]byte(strings.Join(kept, "\n")+"\n"), existing); err != nil {
		return nil, err
	}
	removeAcmeKey(domain)
	if err := exec.Command("systemctl", "enable", "--now", "named").Run(); err != nil {
		return nil, fmt.Errorf("start named: %w", err)
	}
	if err := exec.Command("systemctl", "reload", "named").Run(); err != nil {
		return nil, fmt.Errorf("reload named: %w", err)
	}
	return map[string]any{"domain": domain, "records": len(records), "zoneFile": zonePath, "serial": serial}, nil
}

// pureFTPConfig renders pure-ftpd.conf; empty settings get defaults.
func pureFTPConfig(settings map[string]string) string {
	maxClients := settings["maxClients"]
	if maxClients == "" {
		maxClients = "50"
	}
	maxPerIP := settings["maxPerIP"]
	if maxPerIP == "" {
		maxPerIP = "8"
	}
	passiveMin := settings["passiveMin"]
	if passiveMin == "" {
		passiveMin = "30000"
	}
	passiveMax := settings["passiveMax"]
	if passiveMax == "" {
		passiveMax = "30100"
	}
	banner := settings["banner"]
	if banner == "" {
		banner = "Otono Panel FTP"
	}
	return fmt.Sprintf(`# Otono Panel v3 Pure-FTPd configuration
PureDB /etc/pure-ftpd/pureftpd.pdb
ChrootEveryone yes
NoAnonymous yes
Daemonize yes
MaxClientsNumber %s
MaxClientsPerIP %s
PassivePortRange %s %s
`, maxClients, maxPerIP, passiveMin, passiveMax)
}

// ensurePureFTP writes the Pure-FTPd config and makes sure the password file exists (0600).
func ensurePureFTP(settings map[string]string) error {
	if err := os.MkdirAll("/etc/pure-ftpd", 0755); err != nil {
		return err
	}
	if err := os.WriteFile("/etc/pure-ftpd/pure-ftpd.conf", []byte(pureFTPConfig(settings)), 0644); err != nil {
		return err
	}
	_ = exec.Command("touch", "/etc/pure-ftpd/pureftpd.passwd").Run()
	_ = exec.Command("chmod", "0600", "/etc/pure-ftpd/pureftpd.passwd").Run()
	return nil
}

// purePWDB rebuilds the PureDB file that Pure-FTPd reads from the password file.
func purePWDB() error {
	out, err := exec.Command("pure-pw", "mkdb", "/etc/pure-ftpd/pureftpd.pdb", "-f", "/etc/pure-ftpd/pureftpd.passwd").CombinedOutput()
	if err != nil {
		return fmt.Errorf("pure-pw mkdb: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// ftpCreate adds a virtual FTP login (or sets its password). The login maps to the
// account's uid and gid and is locked into a folder inside the account home.
// ftpLoginHome checks an FTP login's folder: the account home or a folder in it
// (login@domain users get one). cleanManagedHome takes only /home/<user>, so the folder is
// checked against the account home here. No ":" or newline: the folder is a field of the
// Pure-FTPd password file. An empty accountHome means the folder is the account home.
func ftpLoginHome(rawHome, rawAccountHome string) (home, accountHome string, err error) {
	if rawAccountHome == "" {
		rawAccountHome = rawHome
	}
	if accountHome, err = cleanManagedHome(rawAccountHome); err != nil {
		return "", "", errors.New("invalid account home")
	}
	home = filepath.Clean(rawHome)
	if strings.ContainsAny(rawHome, ":\r\n\x00\\") || strings.Contains(rawHome, "..") || (home != accountHome && !strings.HasPrefix(home, accountHome+"/")) {
		return "", "", errors.New("invalid FTP home")
	}
	return home, accountHome, nil
}

func ftpCreate(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	password := str(payload, "password")
	// systemUser owns the files; username is the FTP login (the Linux user, or login@domain).
	systemUser := str(payload, "systemUser")
	if systemUser == "" {
		systemUser = username
	}
	home, accountHome, err := ftpLoginHome(str(payload, "homeDir"), str(payload, "accountHome"))
	if err != nil {
		return nil, err
	}
	// A bad hash is refused before pure-pw writes anything.
	if hash := str(payload, "passwordHash"); hash != "" && !validFTPHash(hash) {
		return nil, errors.New("invalid FTP password hash")
	}
	if !usernameRE.MatchString(systemUser) || !(usernameRE.MatchString(username) || ftpVirtualRE.MatchString(username)) {
		return nil, errors.New("invalid FTP account")
	}
	if home != accountHome && !strings.HasPrefix(home, accountHome+"/") {
		return nil, errors.New("FTP home escapes the account home")
	}
	if len(password) < 12 || strings.ContainsAny(password, ":\r\n") {
		return nil, errors.New("invalid FTP password")
	}
	uidOut, err := exec.Command("id", "-u", systemUser).Output()
	if err != nil {
		return nil, errors.New("Linux account does not exist")
	}
	gidOut, err := exec.Command("id", "-g", systemUser).Output()
	if err != nil {
		return nil, errors.New("Linux account has no group")
	}
	if home != accountHome {
		// Create the directory as the account user so a planted symlink cannot redirect a root mkdir.
		if out, err := exec.Command("runuser", "-u", systemUser, "--", "mkdir", "-p", "--", home).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("FTP directory: %s", strings.TrimSpace(string(out)))
		}
		real, err := filepath.EvalSymlinks(home)
		if err != nil || (real != accountHome && !strings.HasPrefix(real, accountHome+"/")) {
			return nil, errors.New("FTP home escapes the account home")
		}
	}
	if err := ensurePureFTP(map[string]string{}); err != nil {
		return nil, err
	}
	args := []string{"useradd", username, "-u", strings.TrimSpace(string(uidOut)), "-g", strings.TrimSpace(string(gidOut)), "-d", home, "-m"}
	cmd := exec.Command("pure-pw", args...)
	cmd.Stdin = strings.NewReader(password + "\n" + password + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		if !strings.Contains(strings.ToLower(string(out)), "already exists") {
			return nil, fmt.Errorf("pure-pw useradd: %s", strings.TrimSpace(string(out)))
		}
		// An entry left from before may have another uid or folder: make it again, so the
		// login maps to this account's user and folder.
		_ = exec.Command("pure-pw", "userdel", username).Run()
		again := exec.Command("pure-pw", args...)
		again.Stdin = strings.NewReader(password + "\n" + password + "\n")
		if out, err := again.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("pure-pw useradd: %s", strings.TrimSpace(string(out)))
		}
	}
	// Restore account: the login keeps the password it had (its hash from the backup's
	// panel.json); the random password above only made the entry.
	if hash := str(payload, "passwordHash"); hash != "" {
		if err := ftpSetHash(username, hash); err != nil {
			_ = exec.Command("pure-pw", "userdel", username).Run()
			return nil, err
		}
	}
	if err := purePWDB(); err != nil {
		return nil, err
	}
	_ = exec.Command("systemctl", "disable", "--now", "vsftpd").Run()
	if err := exec.Command("systemctl", "enable", "--now", "pure-ftpd").Run(); err != nil {
		return nil, fmt.Errorf("start pure-ftpd: %w", err)
	}
	_ = exec.Command("systemctl", "restart", "pure-ftpd").Run()
	return map[string]any{"username": username, "home": home, "active": true, "backend": "pure-ftpd"}, nil
}

// ftpDelete removes a virtual FTP login.
func ftpDelete(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	if !usernameRE.MatchString(username) && !ftpVirtualRE.MatchString(username) {
		return nil, errors.New("invalid FTP account")
	}
	if out, err := exec.Command("pure-pw", "userdel", username, "-m").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("pure-pw userdel: %s", strings.TrimSpace(string(out)))
	}
	if err := purePWDB(); err != nil {
		return nil, err
	}
	_ = exec.Command("systemctl", "restart", "pure-ftpd").Run()
	return map[string]any{"username": username, "removed": true}, nil
}

// ftpSettings applies the server-wide FTP limits and restarts Pure-FTPd.
func ftpSettings(payload map[string]any) (map[string]any, error) {
	settings := map[string]string{
		"maxClients": str(payload, "maxClients"), "maxPerIP": str(payload, "maxPerIP"),
		"passiveMin": str(payload, "passiveMin"), "passiveMax": str(payload, "passiveMax"),
		"banner": str(payload, "banner"),
	}
	if err := ensurePureFTP(settings); err != nil {
		return nil, err
	}
	if err := exec.Command("systemctl", "restart", "pure-ftpd").Run(); err != nil {
		return nil, fmt.Errorf("pure-ftpd restart: %w", err)
	}
	return map[string]any{"settings": settings}, nil
}

// certificateInfo returns the issuer name and the expiry of the first certificate in certPEM.
func certificateInfo(certPEM []byte) (string, time.Time, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "", time.Time{}, errors.New("invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", time.Time{}, errors.New("invalid certificate")
	}
	return cert.Issuer.CommonName, cert.NotAfter.UTC(), nil
}

// sslFilesMu orders certificate installs, so a self-signed fallback never overwrites a
// certificate installed between its check and its write.
var sslFilesMu sync.Mutex

// sslInstall installs a certificate and key for a site and points the web server at them.
func sslInstall(payload map[string]any) (map[string]any, error) {
	sslFilesMu.Lock()
	defer sslFilesMu.Unlock()
	return sslInstallLocked(payload)
}

// sslInstallLocked does the work of sslInstall; the caller holds sslFilesMu.
func sslInstallLocked(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	certPEM := str(payload, "certificate")
	keyPEM := str(payload, "privateKey")
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	if certPEM == "" || keyPEM == "" || !strings.Contains(certPEM, "BEGIN CERTIFICATE") || !strings.Contains(keyPEM, "PRIVATE KEY") {
		return nil, errors.New("certificate and private key are required")
	}
	issuer, notAfter, err := certificateInfo([]byte(certPEM))
	if err != nil {
		return nil, err
	}
	// Nothing is written until the key matches the certificate and the leaf covers the domain.
	keyPair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, errors.New("certificate and private key do not match")
	}
	if len(keyPair.Certificate) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(keyPair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if err := leaf.VerifyHostname(domain); err != nil {
		return nil, fmt.Errorf("certificate does not cover %s: %w", domain, err)
	}
	sslDir := "/etc/otono/ssl"
	if err := os.MkdirAll(sslDir, 0700); err != nil {
		return nil, err
	}
	certPath := filepath.Join(sslDir, domain+".crt")
	keyPath := filepath.Join(sslDir, domain+".key")
	if err := os.WriteFile(certPath, []byte(certPEM), 0644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, []byte(keyPEM), 0600); err != nil {
		return nil, err
	}
	_ = os.Chmod(certPath, 0644)
	_ = os.Chmod(keyPath, 0600)
	_ = exec.Command("chcon", "-t", "cert_t", certPath).Run()
	_ = exec.Command("chcon", "-t", "cert_t", keyPath).Run()

	safe := strings.ReplaceAll(domain, ".", "_")
	if currentStack() == "openlitespeed" {
		if err := olsSiteTLS(domain); err != nil {
			return nil, err
		}
		return map[string]any{"domain": domain, "issuer": issuer, "notAfter": notAfter.Format(time.RFC3339), "certificatePath": certPath}, nil
	}
	if !nginxFront() {
		if err := apacheSiteTLS(domain); err != nil {
			return nil, err
		}
		return map[string]any{"domain": domain, "issuer": issuer, "notAfter": notAfter.Format(time.RFC3339), "certificatePath": certPath}, nil
	}
	configPath := "/etc/nginx/conf.d/otono-" + safe + ".conf"
	original, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("site config: %w", err)
	}
	config := string(original)
	config = regexp.MustCompile(`(?m)^\s*ssl_certificate\s+.*$`).ReplaceAllString(config, "")
	config = regexp.MustCompile(`(?m)^\s*ssl_certificate_key\s+.*$`).ReplaceAllString(config, "")
	config = nginxAddTLSListen(config)
	if !nginxListen443RE.MatchString(config) { // no plain port 80 listen to add it after: never report TLS that is not served
		return nil, errors.New("site config has no listen 80 line to add HTTPS to: apply the site again")
	}
	config = strings.Replace(config, "server {", fmt.Sprintf("server {\n    ssl_certificate %s;\n    ssl_certificate_key %s;", certPath, keyPath), 1)
	if err := os.WriteFile(configPath, []byte(config), 0644); err != nil {
		return nil, err
	}
	if out, err := exec.Command("nginx", "-t").CombinedOutput(); err != nil {
		_ = os.WriteFile(configPath, original, 0644)
		return nil, fmt.Errorf("nginx test: %s", strings.TrimSpace(string(out)))
	}
	if err := reloadNginx(); err != nil {
		_ = os.WriteFile(configPath, original, 0644)
		return nil, fmt.Errorf("nginx reload: %w", err)
	}
	return map[string]any{"domain": domain, "issuer": issuer, "notAfter": notAfter.Format(time.RFC3339), "certificatePath": certPath}, nil
}

// sslIssue gets a certificate from an ACME CA with certbot (http-01 through the document
// root, or dns-01 through a short-lived update key) and installs it.
func sslIssue(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	root := str(payload, "documentRoot")
	email := str(payload, "email")
	if !domainRE.MatchString(domain) || !strings.HasPrefix(root, "/home") || !strings.Contains(email, "@") {
		return nil, errors.New("invalid ACME request")
	}
	staging, _ := payload["staging"].(bool)
	challenge := strings.ToLower(str(payload, "challenge"))
	if challenge == "" {
		challenge = "http-01"
	}
	var args []string
	if challenge == "dns-01" {
		// The zone takes dynamic updates only while certbot runs.
		defer acmeDNSRevoke(domain)
		if _, err := acmeDNSPrepare(map[string]any{"domain": domain}); err != nil {
			return nil, err
		}
		args = []string{"certonly", "--manual", "--preferred-challenges", "dns", "--manual-auth-hook", acmeAuthHook, "--manual-cleanup-hook", acmeCleanupHook, "-d", domain}
	} else {
		var err error
		if args, err = acmeHTTPArgs(domain, root); err != nil {
			return nil, err
		}
	}
	// mail.<domain> on the same certificate, so mail apps asking for it get it (mail_tls.go).
	mailName := ""
	if challenge != "dns-01" {
		mailName = mailACMEName(domain)
	}
	withMail := args
	if mailName != "" {
		withMail = append(append([]string{}, args...), "-d", mailName)
	}
	// --cert-name keeps /etc/letsencrypt/live/<domain> when the names change; --expand adds mail.<domain> to an older one.
	tail := []string{"--cert-name", domain, "--expand", "--non-interactive", "--agree-tos", "-m", email, "--keep-until-expiring"}
	ca, err := acmeServerArgsFor(payload, staging, domain)
	if err != nil {
		return nil, err
	}
	// A certificate not yet due that already has every name stays: a name set that differs from
	// the lineage's (mail name not checkable this time, dns-01) would otherwise reissue and drop it.
	live := "/etc/letsencrypt/live/" + domain + "/"
	if pair, err := tls.LoadX509KeyPair(live+"fullchain.pem", live+"privkey.pem"); err == nil {
		if leaf, err := x509.ParseCertificate(pair.Certificate[0]); err == nil && time.Until(leaf.NotAfter) > 30*24*time.Hour &&
			leaf.VerifyHostname(domain) == nil && (mailName == "" || leaf.VerifyHostname(mailName) == nil) {
			certPEM, _ := os.ReadFile(live + "fullchain.pem")
			keyPEM, _ := os.ReadFile(live + "privkey.pem")
			return sslInstall(map[string]any{"domain": domain, "certificate": string(certPEM), "privateKey": string(keyPEM)})
		}
	}
	note := ""
	out, err := exec.Command("certbot", append(append(withMail, tail...), ca...)...).CombinedOutput()
	if err != nil && mailName != "" && strings.Contains(string(out), mailName) {
		// The mail name is extra: the site must not lose its certificate over it.
		note = mailName + " left out: its check failed (" + lastLines(string(out), 1) + ")"
		log.Printf("ssl %s: %s", domain, note)
		out, err = exec.Command("certbot", append(append(args, tail...), ca...)...).CombinedOutput()
	}
	if err != nil {
		return nil, fmt.Errorf("certbot: %s", strings.TrimSpace(string(out)))
	}
	if note != "" {
		res, err := sslIssueInstall(domain)
		if res != nil {
			res["note"] = note
		}
		return res, err
	}
	return sslIssueInstall(domain)
}

// sslSelfSigned gives a site without a certificate a self-signed one (Tweak settings), so HTTPS
// answers until AutoSSL or an import replaces the files. A site that has any certificate is left alone.
func sslSelfSigned(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	sslFilesMu.Lock()
	defer sslFilesMu.Unlock()
	if fileExists("/etc/otono/ssl/" + domain + ".crt") {
		return map[string]any{"domain": domain, "skipped": true}, nil
	}
	certPEM, keyPEM, err := selfSignedPEM([]string{domain, "www." + domain}, 1)
	if err != nil {
		return nil, err
	}
	return sslInstallLocked(map[string]any{"domain": domain, "certificate": string(certPEM), "privateKey": string(keyPEM)})
}

// selfSignedPEM makes a self-signed P-256 certificate for names (the first is the CN), valid for years.
func selfSignedPEM(names []string, years int) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, nil, err
	}
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(years, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), nil
}

// sslIssueInstall installs the certificate certbot keeps under /etc/letsencrypt/live/<domain>.
func sslIssueInstall(domain string) (map[string]any, error) {
	certPEM, err := os.ReadFile("/etc/letsencrypt/live/" + domain + "/fullchain.pem")
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile("/etc/letsencrypt/live/" + domain + "/privkey.pem")
	if err != nil {
		return nil, err
	}
	return sslInstall(map[string]any{"domain": domain, "certificate": string(certPEM), "privateKey": string(keyPEM)})
}

// acmeServerArgs is the CA part of a certbot command. A custom CA replaces Let's Encrypt;
// certbot rejects --staging together with --server.
// acmeServerArgsFor adds the key type (Tweak settings) for a certificate lineage that does not
// exist yet; an existing one keeps its type, which certbot would not change without asking.
func acmeServerArgsFor(payload map[string]any, staging bool, certName string) ([]string, error) {
	var keyArgs []string
	if kt := str(payload, "keyType"); (kt == "ecdsa" || kt == "rsa") && certName != "" && !fileExists("/etc/letsencrypt/renewal/"+certName+".conf") {
		keyArgs = []string{"--key-type", kt}
		if kt == "rsa" {
			keyArgs = append(keyArgs, "--rsa-key-size", "2048")
		}
	}
	server := str(payload, "server")
	if server == "" {
		if staging || os.Getenv("OTONO_ACME_STAGING") == "1" {
			return append(keyArgs, "--staging"), nil
		}
		return keyArgs, nil
	}
	if !strings.HasPrefix(server, "https://") || strings.ContainsAny(server, " \t\r\n") {
		return nil, errors.New("invalid ACME directory URL")
	}
	args := append(keyArgs, "--server", server)
	if kid, hmac := str(payload, "eabKid"), str(payload, "eabHmac"); kid != "" && hmac != "" {
		if strings.HasPrefix(kid, "-") || strings.HasPrefix(hmac, "-") {
			return nil, errors.New("invalid EAB credentials")
		}
		args = append(args, "--eab-kid", kid, "--eab-hmac-key", hmac)
	}
	return args, nil
}

// ensureVmail creates the vmail user (uid and gid 5000) and /var/vmail, the store of every mailbox.
func ensureVmail() error {
	if _, err := os.Stat("/var/vmail"); os.IsNotExist(err) {
		_ = exec.Command("groupadd", "-g", "5000", "vmail").Run()
		_ = exec.Command("useradd", "-r", "-u", "5000", "-g", "vmail", "-d", "/var/vmail", "-s", "/sbin/nologin", "vmail").Run()
	}
	if err := os.MkdirAll("/var/vmail", 0770); err != nil {
		return err
	}
	_ = os.Chown("/var/vmail", 5000, 5000)
	_ = os.Chmod("/var/vmail", 0770)
	_ = exec.Command("chcon", "-R", "-t", "mail_spool_t", "/var/vmail").Run()
	return nil
}

// dovecotUsersFile is Dovecot's passwd-file of mailboxes, with their password hashes.
const dovecotUsersFile = "/etc/dovecot/otono-users"

// dovecotGID returns the dovecot group id, or 0 when the group does not exist.
func dovecotGID() int {
	gid := 0
	if g, err := user.LookupGroup("dovecot"); err == nil {
		gid, _ = strconv.Atoi(g.Gid)
	}
	return gid
}

// protectDovecotUsers sets root:dovecot 0640 on the mailbox passwd-file. Older builds made
// it 0644, so any local user could copy every mailbox hash.
func protectDovecotUsers() {
	_ = os.Chown(dovecotUsersFile, 0, dovecotGID())
	_ = os.Chmod(dovecotUsersFile, 0640)
}

// writeMailFile replaces a mail map through a temporary file and a rename, so readers never see half a file.
func writeMailFile(path, content string) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".otono-mail-*.tmp")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer os.Remove(name)
	if _, err := temp.WriteString(content); err != nil {
		temp.Close()
		return err
	}
	mode := os.FileMode(0644)
	if path == dovecotUsersFile {
		// It holds the mailbox password hashes: readable by root and Dovecot only.
		mode = 0640
		if err := temp.Chown(0, dovecotGID()); err != nil {
			temp.Close()
			return err
		}
	}
	if err := temp.Chmod(mode); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// mailMapMu serialises every read-modify-write of the Postfix maps (otono-mailboxes,
// otono-domains, the relay domains, the catch-all file): two edits at once would lose one.
// Taken after forwarderMu and mailUsersMu, before aliasMapMu.
var mailMapMu sync.Mutex

// readMailMap reads a mail map that is about to be written back. Only a missing file is
// empty: any other failed read is an error, or the write would drop every line in it.
func readMailMap(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	return string(raw), nil
}

// appendMailLine adds line to a mail map unless it is there already; the file is kept sorted.
func appendMailLine(path, line string) error {
	mailMapMu.Lock()
	defer mailMapMu.Unlock()
	text, err := readMailMap(path)
	if err != nil {
		return err
	}
	var lines []string
	found := false
	for _, existing := range strings.Split(text, "\n") {
		if strings.TrimSpace(existing) == "" {
			continue
		}
		if existing == line {
			found = true
		}
		lines = append(lines, existing)
	}
	if !found {
		lines = append(lines, line)
	}
	sort.Strings(lines)
	return writeMailFile(path, strings.Join(lines, "\n")+"\n")
}

// mailReload makes Postfix and Dovecot read their maps and config again.
func mailReload() error {
	if err := reloadPostfix(); err != nil {
		return err
	}
	if err := exec.Command("systemctl", "reload", "dovecot").Run(); err != nil {
		return fmt.Errorf("dovecot reload: %w", err)
	}
	return nil
}

// reloadPostfix makes Postfix re-read main.cf, master.cf and the texthash maps. A
// reload, unlike a restart, does not count toward systemd's start limit (5 in 10 s),
// which a burst of mail jobs used to hit.
func reloadPostfix() error {
	if exec.Command("systemctl", "is-active", "--quiet", "postfix").Run() == nil {
		if out, err := exec.Command("postfix", "reload").CombinedOutput(); err != nil {
			return fmt.Errorf("postfix reload: %s", strings.TrimSpace(string(out)))
		}
		return nil
	}
	return restartPostfix()
}

// restartPostfix restarts Postfix; reset-failed first, in case systemd's start limit was hit.
func restartPostfix() error {
	_ = exec.Command("systemctl", "reset-failed", "postfix").Run()
	if out, err := exec.Command("systemctl", "restart", "postfix").CombinedOutput(); err != nil {
		return fmt.Errorf("postfix restart: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

// mailTLSFiles returns the certificate and key chosen for mail, or "" twice when none is usable.
func mailTLSFiles() (string, string) {
	raw, err := os.ReadFile("/etc/otono/mail/tls.conf")
	if err != nil {
		return "", ""
	}
	cert, key := "", ""
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "cert=") {
			cert = strings.TrimSpace(strings.TrimPrefix(line, "cert="))
		}
		if strings.HasPrefix(line, "key=") {
			key = strings.TrimSpace(strings.TrimPrefix(line, "key="))
		}
	}
	if !strings.HasPrefix(cert, "/etc/otono/ssl/") || !strings.HasPrefix(key, "/etc/otono/ssl/") {
		return "", ""
	}
	if _, err := os.Stat(cert); err != nil {
		return "", ""
	}
	if _, err := os.Stat(key); err != nil {
		return "", ""
	}
	return cert, key
}

// mailConfigure sets up virtual mail: the Postfix maps and settings, the Dovecot config,
// the content filter transport and, with TLS, the submission ports. It is safe to run again.
func mailConfigure() error {
	if err := ensureVmail(); err != nil {
		return err
	}
	// suspendPassdb before the Dovecot config names it: a missing passwd-file fails every login.
	for _, path := range []string{"/etc/postfix/otono-domains", "/etc/postfix/otono-mailboxes", "/etc/postfix/otono-aliases", catchallPath, "/etc/dovecot/otono-users", relayDomainsPath, diagMapPath, dmarcMapPath, suspendPassdb, suspendAliasMap} {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			_ = writeMailFile(path, "")
		}
	}
	tlsCert, tlsKey := mailTLSFiles()
	// Listening addresses change only with a full restart, not a reload.
	previousInterfaces, _ := exec.Command("postconf", "-h", "inet_interfaces").Output()
	settings := [][2]string{
		{"inet_interfaces", "all"},
		{"virtual_mailbox_domains", "texthash:/etc/postfix/otono-domains"},
		// Backup-MX domains (Email Routing): accepted here and relayed to the domain's MX.
		{"relay_domains", "texthash:" + relayDomainsPath},
		// Postfix's default minus relay_domains: a backup MX for d.com must not relay *.d.com.
		{"parent_domain_matches_subdomains", "debug_peer_list,fast_flush_domains,mynetworks,permit_mx_backup_networks,qmqpd_authorized_clients,smtpd_access_maps"},
		{"virtual_mailbox_maps", "texthash:/etc/postfix/otono-mailboxes, texthash:" + diagMapPath + ", texthash:" + dmarcMapPath}, // diagnostic inbox and DMARC report addresses
		// First: suspended domains (mail_suspend.go).
		{"virtual_alias_maps", "texthash:" + suspendAliasMap + ", texthash:/etc/postfix/otono-aliases, texthash:" + catchallPath},
		{"virtual_uid_maps", "static:5000"},
		{"virtual_gid_maps", "static:5000"},
		{"virtual_mailbox_base", "/var/vmail"},
		{"home_mailbox", "Maildir/"},
		{"smtpd_sasl_type", "dovecot"},
		{"smtpd_sasl_path", "private/auth"},
		{"virtual_transport", "lmtp:unix:private/dovecot-lmtp"},
		{"smtpd_sasl_auth_enable", "yes"},
		{"smtpd_recipient_restrictions", smtpRestrictionsEnsured()}, // keeps greylisting, blocklists and the hostname rule
		{"default_rbl_reply", smtpRBLReply},                         // no list name: a Spamhaus DQS zone carries the account key
		{"smtpd_policy_service_default_action", "DUNNO"},            // greylisting: the agent down must not refuse all mail
	}
	for _, setting := range settings {
		if out, err := exec.Command("postconf", "-e", setting[0]+"="+setting[1]).CombinedOutput(); err != nil {
			return fmt.Errorf("postconf %s: %s", setting[0], strings.TrimSpace(string(out)))
		}
	}
	if err := pipeResync(); err != nil { // pipe forwarders (mail_pipe.go)
		return err
	}
	if tlsCert != "" && tlsKey != "" {
		for _, setting := range [][2]string{{"smtpd_tls_cert_file", tlsCert}, {"smtpd_tls_key_file", tlsKey}, {"smtpd_tls_security_level", "may"}, {"smtp_tls_security_level", "may"}, {"smtpd_tls_protocols", ">=TLSv1.2"}, {"smtpd_tls_mandatory_protocols", ">=TLSv1.2"}} {
			_, _ = exec.Command("postconf", "-e", setting[0]+"="+setting[1]).CombinedOutput()
		}
	}
	dovecot := `# Otono Panel v3 virtual mail
protocols = imap pop3 lmtp
mail_chroot = /
service imap-login {
  chroot = /
}
service pop3-login {
  chroot = /
}
mail_location = maildir:/var/vmail/%d/%n
mail_privileged_group = mail
disable_plaintext_auth = no
auth_mechanisms = plain login
mail_plugins = $mail_plugins quota
plugin {
  sieve = /var/vmail/%d/%n/sieve/dovecot.sieve
  quota = maildir:User quota
}
# $mail_plugins keeps quota for delivery: a bare list here dropped it, so full mailboxes kept taking mail.
protocol lmtp {
  mail_plugins = $mail_plugins sieve
}
# Suspended accounts (mail_suspend.go): their domains cannot sign in, webmail included.
passdb {
  driver = passwd-file
  args = username_format=%d /etc/dovecot/otono-suspended
  deny = yes
}
passdb {
  driver = passwd-file
  args = scheme=SHA512-CRYPT username_format=%u /etc/dovecot/otono-users
}
# Webmail sign-on secrets (mail_sso.go): from this server only, until they expire.
passdb {
  driver = passwd-file
  args = scheme=SHA512-CRYPT username_format=%u /etc/dovecot/otono-sso
}
userdb {
  driver = passwd-file
  args = username_format=%u /etc/dovecot/otono-users
}
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
service lmtp {
  unix_listener /var/spool/postfix/private/dovecot-lmtp {
    mode = 0600
    user = postfix
    group = postfix
  }
}
`
	if tlsCert != "" && tlsKey != "" {
		dovecot += fmt.Sprintf("\nssl = yes\nssl_cert = <%s\nssl_key = <%s\nssl_min_protocol = TLSv1.2\n", tlsCert, tlsKey)
	}
	// The sign-on passdb must exist, or wrong passwords become temporary failures.
	if !fileExists(mailSSOPassdb) {
		_ = writeOwnedBy(mailSSOPassdb, nil, 0640, "dovecot")
	}
	if err := os.WriteFile("/etc/dovecot/conf.d/99-otono.conf", []byte(dovecot), 0644); err != nil {
		return err
	}
	if err := ensureBoxtrapperTransport(); err != nil {
		return err
	}
	if tlsCert != "" && tlsKey != "" {
		if err := ensureSubmission(); err != nil {
			log.Printf("mail submission ports: %v", err)
		}
	}
	if err := ensureAutoconfig(panelPortEnv()); err != nil {
		log.Printf("mail autoconfig: %v", err)
	}
	protectDovecotUsers()
	_ = exec.Command("systemctl", "enable", "--now", "postfix").Run()
	_ = exec.Command("systemctl", "enable", "--now", "dovecot").Run()
	if strings.TrimSpace(string(previousInterfaces)) != "all" {
		if err := restartPostfix(); err != nil {
			return err
		}
	}
	return mailReload()
}

// masterCfMu serialises edits of /etc/postfix/master.cf.
var masterCfMu sync.Mutex

// ensureBoxtrapperTransport rewrites the agent's part of master.cf: the pipe to the mail
// filter and the socket through which filtered mail comes back without being filtered again.
func ensureBoxtrapperTransport() error {
	masterCfMu.Lock()
	defer masterCfMu.Unlock()
	master, err := os.ReadFile("/etc/postfix/master.cf")
	if err != nil {
		return err
	}
	lines := []string{}
	skipContinuation := false
	for _, line := range strings.Split(string(master), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "# Otono Panel v3 content filter and loop-free reinjection" {
			continue
		} // re-added below once
		if strings.Contains(trimmed, "otono-boxtrapper") || strings.Contains(trimmed, "otono-reinject") || strings.Contains(trimmed, "127.0.0.1:2525") {
			skipContinuation = true
			continue
		}
		if skipContinuation && strings.HasPrefix(trimmed, "-o ") {
			continue
		}
		skipContinuation = false
		lines = append(lines, line)
	}
	addition := "# Otono Panel v3 content filter and loop-free reinjection\n" +
		"otono-boxtrapper unix - n n - - pipe flags=Rq user=otono argv=/usr/local/bin/otono-mailfilter ${sender} ${recipient} client=${client_address} helo=${client_helo} rdns=${client_hostname} sasl=${sasl_username}\n" +
		// private/ socket: root and Postfix only. Postfix treats it as localhost[127.0.0.1] (mynetworks, milters).
		"otono-reinject unix - - n - - smtpd\n" +
		"  -o content_filter=\n" +
		"  -o receive_override_options=" + reinjectOverrides() + "\n" +
		"  -o smtpd_recipient_restrictions=permit_mynetworks,reject\n" +
		// Filtered or released mail must not meet the admin's checks for outside clients again.
		"  -o smtpd_relay_restrictions=permit_mynetworks,reject\n" +
		"  -o smtpd_client_restrictions=\n  -o smtpd_helo_restrictions=\n  -o smtpd_sender_restrictions=\n  -o smtpd_data_restrictions=\n"
	updated := strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n\n" + addition
	if err := writeFileAtomic("/etc/postfix/master.cf", []byte(updated), 0644); err != nil {
		return err
	}
	_ = os.Chmod("/etc/postfix/master.cf", 0644) // the agent's umask is 0077
	if out, err := exec.Command("postconf", "-e", "content_filter=otono-boxtrapper").CombinedOutput(); err != nil {
		return fmt.Errorf("content_filter: %s", strings.TrimSpace(string(out)))
	}
	// ${recipient} expands to one argument per recipient, and the filter reads only one.
	if out, err := exec.Command("postconf", "-e", "otono-boxtrapper_destination_recipient_limit=1").CombinedOutput(); err != nil {
		return fmt.Errorf("recipient limit: %s", strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("postfix", "check").CombinedOutput(); err != nil {
		return fmt.Errorf("postfix check: %s", strings.TrimSpace(string(out)))
	}
	return reloadPostfix()
}

// mailDomain makes a domain a mail domain: its folder in /var/vmail and its routing.
func mailDomain(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid mail domain")
	}
	if err := mailConfigure(); err != nil {
		return nil, err
	}
	// The panel sends the stored routing, so a rebuilt node gets it back.
	if routing := str(payload, "routing"); routing == "local" || routing == "remote" || routing == "backup" {
		if err := setMailRoutingFile(domain, routing); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(filepath.Join("/var/vmail", domain), 0770); err != nil {
		return nil, err
	}
	_ = os.Chown(filepath.Join("/var/vmail", domain), 5000, 5000)
	_ = os.Chmod(filepath.Join("/var/vmail", domain), 0770)
	_ = exec.Command("chcon", "-R", "-t", "mail_spool_t", filepath.Join("/var/vmail", domain)).Run()
	// Honour the domain's routing: a remote or backup domain must not become local again.
	if err := applyMailRouting(domain, mailRoutingMode(domain)); err != nil {
		return nil, err
	}
	if err := mailReload(); err != nil {
		return nil, err
	}
	return map[string]any{"domain": domain, "active": true}, nil
}

// mailMailbox creates a mailbox or sets its password: the maildir, the Dovecot user line and the Postfix map.
func mailMailbox(payload map[string]any) (map[string]any, error) {
	email := strings.ToLower(str(payload, "email"))
	password := str(payload, "password")
	parts := strings.SplitN(email, "@", 2)
	// The local part follows the username pattern, but may be one character shorter (hence the "x").
	if len(parts) != 2 || !usernameRE.MatchString(parts[0]+"x") || !domainRE.MatchString(parts[1]) {
		return nil, errors.New("invalid mailbox address")
	}
	local, domain := parts[0], parts[1]
	// An imported mailbox (migration_cpanel.go) keeps its crypt(3) hash; the strict pattern
	// keeps ":" and newlines out of the otono-users line.
	imported := str(payload, "passwordHash")
	if imported != "" && !cpCryptRE.MatchString(imported) {
		return nil, errors.New("invalid mailbox password hash")
	}
	if imported == "" && (len(password) < 8 || len(password) > 256 || strings.ContainsAny(password, "\r\n")) {
		return nil, errors.New("invalid mailbox password")
	}
	if err := mailConfigure(); err != nil {
		return nil, err
	}
	hash := []byte("{CRYPT}" + imported + "\n")
	davHash := imported // Radicale gets the same hash (radicale.go)
	if imported == "" {
		crypted, err := sha512Crypt(password) // not doveadm pw -p: argv is readable in /proc
		if err != nil {
			return nil, err
		}
		hash = []byte("{SHA512-CRYPT}" + crypted + "\n")
		davHash = crypted
	}
	owner, err := mailOwnerFrom(payload)
	if err != nil {
		return nil, err
	}
	// A mailbox still in /var/vmail stays there on a password change (mail.home.move moves
	// it); a new one, or one already moved, lives in the account home (mail_home.go).
	_, existingUID, existingDir, existingExtra, existing := mailUserFields(mailUserLine(email))
	if owner == nil && existing && mailInHome(existingDir) {
		// A password change from a caller that sends no owner: the line says who it is.
		owner = mailOwnerFromLine(existingUID, existingDir)
		if owner == nil {
			return nil, errors.New("mailbox owner not found")
		}
	}
	var line, maildir string
	if owner != nil && (!existing || mailInHome(existingDir)) {
		maildir = owner.maildir(domain, local)
		for _, dir := range []string{"cur", "new", "tmp"} {
			if err := mailHomeMkdir(owner, filepath.Join(maildir, dir)); err != nil {
				return nil, err
			}
		}
		line = mailHomeLine(email, strings.TrimSpace(string(hash)), owner, maildir, mailExtraWithoutLocation(existingExtra))
	} else {
		maildir = filepath.Join("/var/vmail", domain, local)
		for _, dir := range []string{"cur", "new", "tmp"} {
			if err := os.MkdirAll(filepath.Join(maildir, dir), 0770); err != nil {
				return nil, err
			}
		}
		_ = os.Chown(maildir, 5000, 5000)
		_ = exec.Command("chown", "-R", "vmail:vmail", maildir).Run()
		_ = exec.Command("chcon", "-R", "-t", "mail_spool_t", maildir).Run()
		line = email + ":" + strings.TrimSpace(string(hash)) + ":5000:5000::" + maildir + "::" + mailExtraWithoutLocation(existingExtra)
	}
	groupware := "calendar-contacts"
	// A hash Radicale cannot check ($1$, short salt) would work there as a plaintext
	// password: the login is removed instead, so an old calendar password does not outlive
	// the mailbox's, and comes back when the mailbox gets a new password.
	if !radicaleHashRE.MatchString(davHash) {
		davHash = ""
		groupware = "calendar-contacts-after-new-password"
	}
	// Both files change under mailUsersMu, so radicale.sync and a second change of the same
	// mailbox cannot leave Radicale with another password than Dovecot. A failed mirror
	// removes the calendar login rather than keep the old password working.
	mailUsersMu.Lock()
	err = mailReplaceLineLocked(email, line)
	if err == nil {
		if derr := radicaleSet(email, davHash); derr != nil {
			groupware = "mailbox-ok-groupware-sync-failed: " + derr.Error()
			_ = radicaleSet(email, "")
		}
	}
	mailUsersMu.Unlock()
	if err != nil {
		return nil, err
	}
	if quota := intValue(payload, "quotaMb", 0); quota > 0 {
		_ = mailUpdateQuotaLine(email, quota)
	}
	if err := appendMailLine("/etc/postfix/otono-mailboxes", email+" "+domain+"/"+local+"/"); err != nil {
		return nil, err
	}
	refreshCatchall() // before the reload: texthash maps are read at daemon start
	if err := mailReload(); err != nil {
		return nil, err
	}
	return map[string]any{"email": email, "maildir": maildir, "active": true, "groupware": groupware}, nil
}

// validMailAddress accepts local@domain made of characters that are safe in the Postfix maps.
func validMailAddress(value string) bool {
	parts := strings.SplitN(strings.ToLower(value), "@", 2)
	if len(parts) != 2 {
		return false
	}
	return mailLocalRE.MatchString(parts[0]) && domainRE.MatchString(parts[1])
}

// mailForwarder sets or removes one alias line (source to destination). A destination
// "|/home/<user>/bin/script" is a pipe forwarder run as payload "user" (mail_pipe.go).
func mailForwarder(payload map[string]any) (map[string]any, error) {
	source := strings.ToLower(str(payload, "source"))
	destination := str(payload, "destination")
	remove, _ := payload["remove"].(bool)
	pipe, isPipe := strings.CutPrefix(destination, "|")
	if !validMailAddress(source) || (!remove && !isPipe && !validMailAddress(destination)) {
		return nil, errors.New("invalid forwarder address")
	}
	forwarderMu.Lock()
	defer forwarderMu.Unlock()
	defer func() { _ = prunePipes() }() // also after a failure: no orphan pipe alias
	if !remove && isPipe {
		alias, err := pipeSet(str(payload, "user"), pipe)
		if err != nil {
			return nil, err
		}
		destination = alias
	}
	path := "/etc/postfix/otono-aliases"
	text, err := readMailMap(path)
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(line, source+" ") || line == source {
			continue
		}
		lines = append(lines, line)
	}
	if !remove {
		lines = append(lines, source+" "+destination)
	}
	sort.Strings(lines)
	if err := writeMailFile(path, strings.Join(lines, "\n")+"\n"); err != nil {
		return nil, err
	}
	if _, err := refreshSuspendAliases(); err != nil { // a new forwarder of a suspended domain stays blocked
		return nil, err
	}
	if err := prunePipes(); err != nil { // the old pipe alias of this source, if any
		return nil, err
	}
	if err := mailReload(); err != nil {
		return nil, err
	}
	return map[string]any{"source": source, "destination": destination, "removed": remove}, nil
}

// mailSieve stores a mailbox's Sieve script and creates the folders its fileinto rules name.
func mailSieve(payload map[string]any) (map[string]any, error) {
	email := strings.ToLower(str(payload, "email"))
	script := str(payload, "script")
	if !validMailAddress(email) {
		return nil, errors.New("invalid mailbox email")
	}
	if len(script) > 256*1024 || strings.Contains(script, "\x00") {
		return nil, errors.New("invalid sieve script")
	}
	parts := strings.SplitN(email, "@", 2)
	dir := filepath.Join("/var/vmail", parts[1], parts[0], "sieve")
	_, uid, maildir, _, _ := mailUserFields(mailUserLine(email))
	if mailInHome(maildir) {
		// In the account home the user writes the script (mail_home.go).
		owner := mailOwnerFromLine(uid, maildir)
		if owner == nil {
			return nil, errors.New("mailbox owner not found")
		}
		dir = filepath.Join(maildir, "sieve")
		if err := mailHomeMkdir(owner, dir); err != nil {
			return nil, err
		}
		if err := userWrite(owner.user, filepath.Join(dir, "dovecot.sieve"), script, "0600"); err != nil {
			return nil, err
		}
	} else {
		if err := os.MkdirAll(dir, 0770); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, "dovecot.sieve"), []byte(script), 0660); err != nil {
			return nil, err
		}
		_ = exec.Command("chown", "-R", "vmail:vmail", dir).Run()
	}
	folderRE := regexp.MustCompile(`fileinto\s+"([^"]+)"`)
	for _, match := range folderRE.FindAllStringSubmatch(script, -1) {
		if len(match) == 2 {
			_ = exec.Command("doveadm", "mailbox", "create", "-u", email, match[1]).Run()
		}
	}
	if !mailInHome(maildir) {
		_ = exec.Command("chcon", "-R", "-t", "mail_spool_t", dir).Run()
	} // a home folder got its label from mailHomeMkdir
	if err := exec.Command("systemctl", "reload", "dovecot").Run(); err != nil {
		return nil, fmt.Errorf("dovecot reload: %w", err)
	}
	return map[string]any{"email": email, "scriptPath": filepath.Join(dir, "dovecot.sieve")}, nil
}

// mailSecurity sets a domain's own options (BoxTrapper). Greylisting, blocklists and the copy of
// all mail are server-wide: mail.smtpchecks (mail_smtpchecks.go).
func mailSecurity(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid mail domain")
	}
	boxtrapper, _ := payload["boxtrapper"].(bool)
	if err := os.MkdirAll("/etc/otono/mail/boxtrapper", 0750); err != nil {
		return nil, err
	}
	if boxtrapper {
		if err := os.WriteFile(filepath.Join("/etc/otono/mail/boxtrapper", domain+".enabled"), []byte("1\n"), 0640); err != nil {
			return nil, err
		}
	} else if err := os.Remove(filepath.Join("/etc/otono/mail/boxtrapper", domain+".enabled")); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	_ = os.Remove("/etc/otono/mail/mailscanner.enabled") // the old hook is gone (mailscanner.go is the engine)
	return map[string]any{"domain": domain, "boxtrapper": boxtrapper}, nil
}

// atoiSafe parses an int; -1 when value is not a number.
func atoiSafe(value string) int {
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return -1
	}
	return parsed
}

// setQuota applies the disk (MB) and inode limits on /home; 0 means unlimited. The
// M suffix matters: setquota counts bare block numbers in KiB.
// setQuota sets the user quota on the filesystem that holds home (/home or /home2).
func setQuota(username, home string, diskMB, inodes int) (string, error) {
	disk := strconv.Itoa(diskMB) + "M"
	if diskMB <= 0 {
		disk = "0"
	}
	out, err := exec.Command("setquota", "-u", username, disk, disk, strconv.Itoa(inodes), strconv.Itoa(inodes), quotaMount(home)).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// quotaMount is the mount point of the filesystem a path lives on.
func quotaMount(path string) string {
	if out, err := exec.Command("findmnt", "-no", "TARGET", "-T", path).Output(); err == nil && strings.TrimSpace(string(out)) != "" {
		return strings.TrimSpace(string(out))
	}
	return "/home"
}

// accountLimits applies the disk and inode quota and records the package limits in the layout.
func accountLimits(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	home := str(payload, "homeDir")
	if !usernameRE.MatchString(username) || (!strings.HasPrefix(home, "/home/") && !strings.HasPrefix(home, "/home2/")) {
		return nil, errors.New("invalid account")
	}
	diskMB := intValue(payload, "diskMb", 0)
	bandwidthMB := intValue(payload, "bandwidthMb", 0)
	if diskMB < 0 || bandwidthMB < 0 {
		return nil, errors.New("limits cannot be negative")
	}
	quotaEnforced := true
	quotaWarning := ""
	inodes := intValue(payload, "inodes", 0)
	if inodes < 0 {
		return nil, errors.New("limits cannot be negative")
	}
	if warning, err := setQuota(username, home, diskMB, inodes); err != nil {
		quotaEnforced = false
		quotaWarning = warning
	}
	if err := layout.Default().UpdateLimits(username, int64(diskMB), int64(bandwidthMB), str(payload, "package")); err != nil {
		return nil, err
	}
	return map[string]any{"username": username, "diskMb": diskMB, "bandwidthMb": bandwidthMB, "quotaEnforced": quotaEnforced, "quotaWarning": quotaWarning}, nil
}

// accountIP moves a site to another IP address: DNS and the layout record it. The configs
// listen on every address (apacheBoundRE in webstack.go); their listen lines are rewritten
// to that form, for configs an older build bound to an address.
func accountIP(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	domain := strings.ToLower(str(payload, "domain"))
	ipText := str(payload, "ipAddress")
	if !usernameRE.MatchString(username) || !domainRE.MatchString(domain) {
		return nil, errors.New("invalid account")
	}
	addr, err := netip.ParseAddr(ipText)
	if err != nil {
		return nil, errors.New("invalid IP address")
	}
	host := addr.String()
	safe := strings.ReplaceAll(domain, ".", "_")
	if currentStack() == "openlitespeed" {
		// OpenLiteSpeed serves every site on all addresses (name-based): only the layout records the IP.
		if err := layout.Default().UpdateIP(username, host); err != nil {
			return nil, err
		}
		return map[string]any{"username": username, "domain": domain, "ipAddress": host}, nil
	}
	if !nginxFront() {
		// Configs listen on every address (apacheBoundRE in webstack.go): this only puts back * in a config
		// an older build bound to an address.
		if err := apacheSiteIP(domain, "*"); err != nil {
			return nil, err
		}
		if err := layout.Default().UpdateIP(username, host); err != nil {
			return nil, err
		}
		return map[string]any{"username": username, "domain": domain, "ipAddress": host}, nil
	}
	configPath := "/etc/nginx/conf.d/otono-" + safe + ".conf"
	original, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("site config: %w", err)
	}
	config := string(original)
	listenRE := regexp.MustCompile(`(?m)^\s*listen\s+[^;]+;`)
	changed := false
	config = listenRE.ReplaceAllStringFunc(config, func(line string) string {
		changed = true
		wild := ""
		if addr.Is6() {
			wild = "[::]:" // a plain "listen 80" is IPv4 only in NGINX
		}
		if strings.Contains(line, "443") {
			return "    listen " + wild + "443 ssl;"
		}
		return "    listen " + wild + "80;"
	})
	if !changed {
		return nil, errors.New("site config has no listen directive")
	}
	if err := os.WriteFile(configPath, []byte(config), 0644); err != nil {
		return nil, err
	}
	if out, err := exec.Command("nginx", "-t").CombinedOutput(); err != nil {
		_ = os.WriteFile(configPath, original, 0644)
		return nil, fmt.Errorf("nginx test: %s", strings.TrimSpace(string(out)))
	}
	if err := reloadNginx(); err != nil {
		_ = os.WriteFile(configPath, original, 0644)
		return nil, fmt.Errorf("nginx reload: %w", err)
	}
	if err := layout.Default().UpdateIP(username, host); err != nil {
		return nil, err
	}
	return map[string]any{"username": username, "domain": domain, "ipAddress": host}, nil
}

// setHomeAside moves a home to .otono-kept on the same disk, a folder only root can enter,
// and returns the new path. "" when there is no home to keep.
func setHomeAside(username, home string) (string, error) {
	info, err := os.Lstat(home)
	parent := filepath.Join(filepath.Dir(home), ".otono-kept")
	if os.IsNotExist(err) {
		// An earlier run that was cut off moved it already: that folder is the kept home.
		moved, _ := filepath.Glob(filepath.Join(parent, username+"-[0-9]*Z"))
		if len(moved) == 0 {
			return "", nil
		}
		return moved[len(moved)-1], nil
	}
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", errors.New("the home is not a folder")
	}
	if err := os.Mkdir(parent, 0700); err != nil && !os.IsExist(err) {
		return "", err
	}
	if err := os.Chmod(parent, 0700); err != nil {
		return "", err
	}
	kept := filepath.Join(parent, username+"-"+time.Now().UTC().Format("20060102T150405Z"))
	return kept, os.Rename(home, kept)
}

// accountTerminate stops everything that runs as the user, deletes the
// user and home, and removes the account's sites and DNS zones.
func accountTerminate(payload map[string]any) (map[string]any, error) {
	username := str(payload, "username")
	home := str(payload, "homeDir")
	domain := str(payload, "domain")
	if moveInProgress(username) {
		return nil, errors.New("the account is being moved; wait for the move to finish")
	}
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid account")
	}
	// /home/<user> or /home2/<user>: an account may have moved to the second disk.
	home, err := cleanManagedHome(home)
	if err != nil {
		return nil, errors.New("invalid account home")
	}
	account, _ := user.Lookup(username)
	if account != nil {
		// Only a panel account: a regular uid whose passwd home is the account home
		// (vmail, nobody or a login user adopted under another home are refused).
		uid, err := strconv.Atoi(account.Uid)
		if err != nil || uid < 1000 || uid > 60000 || filepath.Clean(account.HomeDir) != home {
			return nil, errors.New("refusing to terminate a user that is not this panel account")
		}
	}
	// No archive of the home: the account's scheduled backups stay (retention removes
	// them) and are what a restore uses.
	_ = os.RemoveAll(resticStage(username)) // a crashed backup's dumps and keys
	// Everything that starts processes as the user goes first: Restart=on-failure app units
	// and FPM pools (the FPM master immediately replaces a killed pool worker).
	removeAccountApps(username)
	_ = removeWebdisk(username)
	removeAccountPools(username)
	if account != nil {
		if uid, err := strconv.Atoi(account.Uid); err == nil {
			removeAccountResources(uid)
		}
	}
	jailShellRemove(username, home) // unmount the jail before the home goes
	if _, err := isolationDisable(map[string]any{"username": username, "homeDir": home}); err != nil {
		log.Printf("terminate %s: SSH jail: %v", username, err) // the home still goes; the error names what is left
	}
	olsRemoveSites(func(site olsSite) bool { return site.User == username })
	kept := ""
	if keep, _ := payload["keepHome"].(bool); keep {
		if account != nil { // nothing may write while the home moves
			_ = exec.Command("pkill", "-KILL", "-u", account.Uid).Run()
		}
		if kept, err = setHomeAside(username, home); err != nil {
			return nil, fmt.Errorf("keep the home: %w (the user and the home are still there)", err)
		}
		if kept != "" {
			// Before the user goes: the next account with this uid must not own these files or
			// have them in its quota, also when this run is cut off.
			if out, err := runFor(2*time.Hour, "chown", "-R", "-h", "root:root", "--", kept); err != nil {
				return nil, fmt.Errorf("the home is now %s, but its owner could not be changed: %s; run terminate again", kept, lastLines(out, 2))
			}
		}
	}
	// userdel refuses while the user still runs anything (idle lsphp workers, cron, shells).
	// A shell, cron job or late lsphp worker can still appear: retry a few times.
	for attempt := 1; ; attempt++ {
		if account != nil {
			_ = exec.Command("pkill", "-KILL", "-u", account.Uid).Run()
			time.Sleep(time.Second)
		}
		args := []string{"-r", username}
		if attempt == 5 {
			// Its pools and apps are gone by now, so stopping here would leave dead sites:
			// the last attempt goes ahead although a process survived.
			args = []string{"-f", "-r", username}
		}
		out, err := exec.Command("userdel", args...).CombinedOutput()
		if err == nil || account == nil {
			break
		}
		if _, lookupErr := user.Lookup(username); lookupErr != nil {
			// userdel removed the passwd entry but failed on the home: finish that part here.
			if info, statErr := os.Lstat(home); statErr == nil && info.IsDir() {
				_ = os.RemoveAll(home)
			}
			break
		}
		if attempt == 5 {
			if kept != "" {
				return nil, fmt.Errorf("userdel %s: %s (the home is kept in %s; run terminate again)", username, strings.TrimSpace(string(out)), kept)
			}
			return nil, fmt.Errorf("userdel %s: %s", username, strings.TrimSpace(string(out)))
		}
	}
	if account != nil { // a forced userdel: the uid will be used again
		_ = exec.Command("pkill", "-KILL", "-u", account.Uid).Run()
	}
	// Addon, subdomain, alias and redirect sites have their own web server files.
	extra, _ := payload["domains"].([]any)
	for _, item := range extra {
		if site, _ := item.(string); domainRE.MatchString(site) && site != domain {
			cleanupSite(site, username)
		}
	}
	zones, _ := payload["zones"].([]any)
	for _, item := range zones {
		if zone, _ := item.(string); domainRE.MatchString(zone) && zone != domain {
			cleanupDNS(zone)
		}
	}
	if domain != "" {
		cleanupSite(domain, username)
		if keep, _ := payload["keepZone"].(bool); !keep {
			cleanupDNS(domain)
		}
	}
	// userdel leaves the crontab: the next account of this name would run its jobs.
	if err := os.Remove(filepath.Join("/var/spool/cron", username)); err != nil && !os.IsNotExist(err) {
		log.Printf("terminate %s: crontab: %v", username, err)
	}
	dropped := mailSuspendForget(username) // its domains may be reused; mail kept while suspended goes
	forgetSuspendAliases()
	heldOut := outholdForget(username)
	_ = layout.Default().UpdateStatus(username, "terminated")
	result := map[string]any{"username": username, "terminated": true}
	if kept != "" {
		result["keptHome"] = kept
	}
	if dropped > 0 {
		result["droppedSuspendedMail"] = dropped
	}
	if heldOut > 0 {
		result["droppedHeldOutgoingMail"] = heldOut
	}
	if _, err := os.Lstat(home); err == nil {
		// e.g. an immutable file: the account is gone but the admin must remove this by hand.
		result["warning"] = "home directory " + home + " could not be removed completely"
		log.Printf("terminate %s: %s", username, result["warning"])
	}
	return result, nil
}

var _ = syscall.Getpid

// upgradeFilterTransport rewrites the filter's pipe once on a server whose master.cf
// still has the argv without the client facts (client=..., see ensureBoxtrapperTransport),
// and only while Postfix hands mail to the filter: an administrator who turned the filter
// off keeps master.cf as it is.
func upgradeFilterTransport() {
	master, err := os.ReadFile("/etc/postfix/master.cf")
	if err != nil || !strings.Contains(string(master), "otono-boxtrapper unix") || strings.Contains(string(master), "client=${client_address}") {
		return
	}
	out, err := exec.Command("postconf", "-h", "content_filter").Output()
	if err != nil || strings.TrimSpace(string(out)) != "otono-boxtrapper" {
		return
	}
	if err := ensureBoxtrapperTransport(); err != nil {
		log.Printf("mail filter transport upgrade: %v", err)
	}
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

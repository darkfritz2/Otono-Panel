package main

// Mail TLS without paths to type: the panel's own certificates (/etc/otono/ssl, from AutoSSL or an
// import) are used for mail by name. A valid certificate for the mail hostname (myhostname)
// becomes Postfix's and Dovecot's main certificate; each mail domain with a certificate of its own
// (example.com or mail.example.com) is served by SNI (Postfix tls_server_sni_maps, Dovecot
// local_name). Without a hostname certificate the current one stays. The files are copied to
// /etc/otono/ssl/mail, which only this code changes, so a certificate removed elsewhere never
// leaves Dovecot with a missing file. Runs after each certificate install, at start and hourly.

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	mailCertDir  = "/etc/otono/ssl/mail"
	mailSNIMap   = mailCertDir + "/sni-map"
	mailSNIConf  = "/etc/dovecot/conf.d/99-zz-otono-sni.conf" // after 99-otono.conf (global ssl_cert)
	mailHostCert = mailCertDir + "/hostname.crt"
	mailHostKey  = mailCertDir + "/hostname.key"
)

var mailTLSMu sync.Mutex

// panelCert is a certificate and key pair from /etc/otono/ssl, parsed.
type panelCert struct {
	crt, key string
	leaf     *tls.Certificate
	notAfter time.Time
}

// panelCerts are the valid certificate/key pairs in dir (not expiring within a day).
func panelCerts(dir string) []panelCert {
	paths, _ := filepath.Glob(filepath.Join(dir, "*.crt"))
	out := []panelCert{}
	for _, crt := range paths {
		key := strings.TrimSuffix(crt, ".crt") + ".key"
		pair, err := tls.LoadX509KeyPair(crt, key) // also checks that the key matches
		if err != nil || pair.Leaf == nil {
			continue
		}
		if time.Now().Add(24*time.Hour).After(pair.Leaf.NotAfter) || time.Now().Before(pair.Leaf.NotBefore) {
			continue
		}
		p := pair
		out = append(out, panelCert{crt: crt, key: key, leaf: &p, notAfter: pair.Leaf.NotAfter})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].notAfter.After(out[j].notAfter) }) // longest-lived first
	return out
}

// hostCert is the longest-lived certificate for the server hostname that chains to a trusted
// root (roots nil: the system's). An account can import any certificate for its own domain, with
// extra names from its own CA; only a publicly trusted one may speak for the whole server.
func hostCert(certs []panelCert, host string, roots *x509.CertPool) *panelCert {
	for i := range certs {
		// Only the file sslHostname writes ("_" is never in a domain): not a tenant's <host>.crt, nor
		// its wildcard for a parent domain.
		if filepath.Base(certs[i].crt) != hostCertFile+".crt" {
			continue
		}
		inter := x509.NewCertPool()
		for j, der := range certs[i].leaf.Certificate {
			if j == 0 {
				continue
			}
			if c, err := x509.ParseCertificate(der); err == nil {
				inter.AddCert(c)
			}
		}
		if _, err := certs[i].leaf.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: inter}); err == nil {
			return &certs[i]
		}
	}
	return nil
}

// domainCert is mail domain d's own certificate (<d>.crt, which only d's account can install)
// when it covers name and is not self-signed. Never another file: an account could add a SAN
// for someone else's mail name to its own certificate.
func domainCert(certs []panelCert, d, name string) *panelCert {
	for i := range certs {
		if filepath.Base(certs[i].crt) != d+".crt" {
			continue
		}
		l := certs[i].leaf.Leaf
		if l.VerifyHostname(name) != nil || bytes.Equal(l.RawIssuer, l.RawSubject) {
			return nil
		}
		return &certs[i]
	}
	return nil
}

// copyIfChanged writes src's content to dst (mode) and reports whether it changed.
func copyIfChanged(src, dst string, mode os.FileMode) (bool, error) {
	data, err := os.ReadFile(src)
	if err != nil {
		return false, err
	}
	if old, err := os.ReadFile(dst); err == nil && bytes.Equal(old, data) {
		return false, nil
	}
	if err := writeFileAtomic(dst, data, mode); err != nil {
		return false, err
	}
	return true, os.Chmod(dst, mode)
}

// mailDomains: the mail domains delivered here (Postfix's otono-domains map).
func mailDomains() []string {
	raw, _ := os.ReadFile("/etc/postfix/otono-domains")
	out := []string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) > 0 && domainRE.MatchString(strings.ToLower(f[0])) {
			out = append(out, strings.ToLower(f[0]))
		}
	}
	return out
}

// mailTLSSync applies the certificates; it changes nothing when nothing changed.
func mailTLSSync() error {
	mailTLSMu.Lock()
	defer mailTLSMu.Unlock()
	if _, err := exec.LookPath("postconf"); err != nil {
		return nil
	} // no mail on this server
	if _, err := exec.LookPath("doveconf"); err != nil {
		return nil
	} // no mailboxes: a server for the panel only sends its notices, nobody signs in
	host := mailHostname()
	if host == "" {
		return fmt.Errorf("postconf: no myhostname")
	}
	certs := panelCerts("/etc/otono/ssl")
	if err := os.MkdirAll(mailCertDir, 0700); err != nil {
		return err
	}
	changed, reconfigure := false, false
	// The hostname: a trusted certificate replaces the one in tls.conf.
	if c := hostCert(certs, host, nil); c != nil {
		for _, f := range [][2]string{{c.key, mailHostKey}, {c.crt, mailHostCert}} {
			src, dst := f[0], f[1]
			mode := os.FileMode(0600)
			if dst == mailHostCert {
				mode = 0644
			}
			ch, err := copyIfChanged(src, dst, mode)
			if err != nil {
				return err
			}
			changed = changed || ch
		}
		if cert, _ := mailTLSFiles(); cert != mailHostCert {
			if err := writeFileSynced("/etc/otono/mail/tls.conf", []byte("cert="+mailHostCert+"\nkey="+mailHostKey+"\n"), 0600); err != nil {
				return err
			}
			reconfigure = true
		}
	}
	// Each mail domain: its own trusted certificate, for the bare name and mail.<domain>.
	type sni struct{ name, crt, key string }
	entries := []sni{}
	keep := map[string]bool{"hostname.crt": true, "hostname.key": true, "sni-map": true, "sni-map.lmdb": true, "sni-map.db": true, "sni-map.cdb": true}
	seen := map[string]bool{}
	domains := mailDomains()
	for _, d := range domains {
		seen[d] = true
	} // a mail domain literally named mail.x keeps its own name
	for _, d := range domains {
		for _, name := range []string{d, "mail." + d} {
			if name == host || name != d && seen[name] {
				continue
			}
			seen[name] = true
			c := domainCert(certs, d, name)
			if c == nil {
				continue
			}
			crt, key := filepath.Join(mailCertDir, name+".crt"), filepath.Join(mailCertDir, name+".key")
			for _, f := range [][2]string{{c.key, key}, {c.crt, crt}} { // key first: a reload in between never pairs a new certificate with an old key
				src, dst := f[0], f[1]
				mode := os.FileMode(0600)
				if dst == crt {
					mode = 0644
				}
				ch, err := copyIfChanged(src, dst, mode)
				if err != nil {
					return err
				}
				changed = changed || ch
			}
			keep[name+".crt"], keep[name+".key"] = true, true
			entries = append(entries, sni{name, crt, key})
		}
	}
	// Postfix map (postmap -F stores the key itself: the map stays root-only) and Dovecot names.
	var pmap, dconf strings.Builder
	dconf.WriteString("# Otono Panel: per-domain mail certificates (mail_tls.go).\n")
	for _, e := range entries {
		fmt.Fprintf(&pmap, "%s %s %s\n", e.name, e.key, e.crt)
		fmt.Fprintf(&dconf, "local_name %s {\n  ssl_cert = <%s\n  ssl_key = <%s\n}\n", e.name, e.crt, e.key)
	}
	if old, _ := os.ReadFile(mailSNIMap); string(old) != pmap.String() {
		changed = true
	}
	if old, _ := os.ReadFile(mailSNIConf); len(entries) > 0 && string(old) != dconf.String() || len(entries) == 0 && fileExists(mailSNIConf) {
		changed = true
	}
	// Certificates no longer used.
	if files, err := os.ReadDir(mailCertDir); err == nil {
		for _, f := range files {
			if !keep[f.Name()] {
				_ = os.Remove(filepath.Join(mailCertDir, f.Name()))
				changed = true
			}
		}
	}
	if !changed && !reconfigure {
		return nil
	}
	dbType := "lmdb"
	if out, err := exec.Command("postconf", "-h", "default_database_type").Output(); err == nil && strings.TrimSpace(string(out)) != "" {
		dbType = strings.TrimSpace(string(out))
	}
	if err := writeFileAtomic(mailSNIMap, []byte(pmap.String()), 0600); err != nil {
		return err
	}
	sniValue := ""
	if len(entries) == 0 { // the old map (key material included) goes too
		if old, _ := filepath.Glob(mailSNIMap + ".*"); len(old) > 0 {
			for _, f := range old {
				_ = os.Remove(f)
			}
		}
	}
	if len(entries) > 0 {
		if out, err := exec.Command("postmap", "-F", dbType+":"+mailSNIMap).CombinedOutput(); err != nil {
			return fmt.Errorf("postmap: %s", lastLines(string(out), 2))
		}
		sniValue = dbType + ":" + mailSNIMap
	}
	set := exec.Command("postconf", "-e", "tls_server_sni_maps="+sniValue)
	if sniValue == "" {
		set = exec.Command("postconf", "-X", "tls_server_sni_maps")
	} // back to Postfix's default
	if out, err := set.CombinedOutput(); err != nil {
		return fmt.Errorf("postconf: %s", lastLines(string(out), 2))
	}
	if len(entries) > 0 {
		if err := writeFileAtomic(mailSNIConf, []byte(dconf.String()), 0644); err != nil {
			return err
		}
		_ = os.Chmod(mailSNIConf, 0644)
	} else {
		_ = os.Remove(mailSNIConf)
	}
	_ = exec.Command("restorecon", "-R", mailCertDir, mailSNIConf).Run()
	if out, err := exec.Command("doveconf", "-n").CombinedOutput(); err != nil {
		_ = os.Remove(mailSNIConf) // Dovecot keeps its main certificate
		log.Printf("mail tls: doveconf: %s", lastLines(string(out), 2))
	}
	if reconfigure {
		return mailConfigure()
	} // new main certificate paths for Postfix and Dovecot
	return mailReload()
}

// mailTLSStatus: which certificate mail uses for the hostname and which domains have their own.
func mailTLSStatus() (map[string]any, error) {
	out, _ := exec.Command("postconf", "-h", "myhostname").Output()
	host := strings.TrimSpace(string(out))
	cert, _ := mailTLSFiles()
	primary := map[string]any{"path": cert, "automatic": cert == mailHostCert}
	if cert != "" {
		if pair, err := tls.LoadX509KeyPair(cert, strings.TrimSuffix(cert, ".crt")+".key"); err == nil && pair.Leaf != nil {
			primary["names"], primary["notAfter"] = pair.Leaf.DNSNames, pair.Leaf.NotAfter.Format(time.RFC3339)
			primary["selfSigned"] = bytes.Equal(pair.Leaf.RawIssuer, pair.Leaf.RawSubject)
			primary["coversHostname"] = pair.Leaf.VerifyHostname(host) == nil
		}
	}
	domains := []map[string]any{}
	raw, _ := os.ReadFile(mailSNIMap)
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		item := map[string]any{"name": f[0]}
		if pair, err := tls.LoadX509KeyPair(f[2], f[1]); err == nil && pair.Leaf != nil {
			item["notAfter"] = pair.Leaf.NotAfter.Format(time.RFC3339)
		}
		domains = append(domains, item)
	}
	return map[string]any{"hostname": host, "hostnamePublic": publicHostname(host), "main": primary, "domains": domains}, nil
}

// ---- certificates for mail names: mail.<domain> with each site, and the mail hostname ----

// hostCertFile is the hostname certificate's name in /etc/otono/ssl and its certbot lineage.
const hostCertFile = "_hostname"

// acmeRoot answers http-01 checks for mail.<domain> and the hostname (second server block of
// otono-autoconfig.conf); a site's own name keeps using its document root.
const acmeRoot = "/var/lib/otono-acme" // not under /var/lib/otono (0700): NGINX must reach it

// ensureACMERoot makes the challenge folder and lets NGINX read it.
func ensureACMERoot() error {
	dir := acmeRoot + "/.well-known/acme-challenge"
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	for _, d := range []string{acmeRoot, acmeRoot + "/.well-known", dir} {
		if err := os.Chmod(d, 0755); err != nil {
			return err
		} // agent umask 0077: NGINX reads it
	}
	_ = exec.Command("chcon", "-R", "-t", "httpd_sys_content_t", acmeRoot).Run()
	return nil
}

// mailHostname is Postfix's myhostname in lower case, or "" without Postfix.
func mailHostname() string {
	out, err := exec.Command("postconf", "-h", "myhostname").Output()
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(string(out)))
}

// publicHostname: a name a public CA could issue for (not localhost, not .localdomain).
func publicHostname(h string) bool {
	return domainRE.MatchString(h) && strings.Contains(h, ".") && !strings.HasPrefix(h, "localhost") && !strings.HasSuffix(h, ".localdomain") && !strings.HasSuffix(h, ".local")
}

// panelPortEnv is the admin panel's port: OTONO_ADDR in v3.env, else 2087.
func panelPortEnv() int {
	if _, p, err := net.SplitHostPort(panelEnv()["OTONO_ADDR"]); err == nil {
		if port, err := strconv.Atoi(p); err == nil && port > 0 {
			return port
		}
	}
	return 2087
}

// panelSchemeEnv is the panel's scheme on its port: HTTPS unless OTONO_TLS=0 (config.Load).
func panelSchemeEnv() string {
	if strings.TrimSpace(panelEnv()["OTONO_TLS"]) == "0" {
		return "http"
	}
	return "https"
}

// resolvesHere: name points at an address of this machine. Behind NAT it never does, and the
// mail name is left out rather than failing a check (CAs limit failed checks per hour).
func resolvesHere(name string) bool {
	ips, err := net.LookupHost(name)
	if err != nil || len(ips) == 0 {
		return false
	}
	addrs, _ := net.InterfaceAddrs()
	for _, ip := range ips { // every address: a CA may check any of them
		p, local := net.ParseIP(ip), false
		if p == nil || p.IsLoopback() {
			return false
		}
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(p) {
				local = true
			}
		}
		if !local {
			return false
		}
	}
	return true
}

// mailACMEName is the mail name to add to domain's certificate, or "" when the check could not
// pass: no mail for the domain, no NGINX front to answer it, or DNS pointing elsewhere.
func mailACMEName(domain string) string {
	if !nginxFront() {
		return ""
	}
	found := false
	for _, d := range mailDomains() {
		if d == domain {
			found = true
			break
		}
	}
	name := "mail." + domain
	// A site of that exact name would get the check instead of acmeRoot.
	if !found || siteHasName(name) || !resolvesHere(name) || ensureACMERoot() != nil {
		return ""
	}
	if err := ensureAutoconfig(panelPortEnv()); err != nil {
		return ""
	} // current listen addresses
	return name
}

// ensureHostnameCheck makes port 80 answer the hostname's http-01 check from acmeRoot:
// NGINX's autoconfig block, or Apache's catch-all host when Apache faces clients.
func ensureHostnameCheck() error {
	if nginxFront() {
		return ensureAutoconfig(panelPortEnv())
	}
	if currentStack() == "apache" || currentStack() == "lsws" { // LiteSpeed serves Apache's catch-all
		return ensureApacheACME()
	}
	if currentStack() == "openlitespeed" {
		// otonotools proxies the check to Apache's 8008 host: both files are brought up to
		// date here, so a server already on this stack gets them before a renewal.
		// shortcut: a site named like the hostname gets the check instead (no siteHasName
		// guard), as on the other stacks; give the hostname its own vhost if that happens.
		if err := ensureACMERoot(); err != nil {
			return err
		}
		if err := ensureApacheACME(); err != nil {
			return err
		}
		return refreshOLSTools()
	}
	return nil
}

// refreshOLSTools writes OpenLiteSpeed's host for the server's own pages again and loads it when it changed.
func refreshOLSTools() error {
	olsMu.Lock()
	defer olsMu.Unlock()
	before := mustRead(olsToolsConf)
	if err := olsToolsVhost(); err != nil {
		return err
	}
	if string(before) != string(mustRead(olsToolsConf)) && olsRunning() {
		if out, err := olsReload(); err != nil {
			return fmt.Errorf("openlitespeed reload: %s", lastLines(out, 3))
		}
	}
	return nil
}

// siteHasName: a site's NGINX server block or Apache host (otono-*.conf) carries name exactly.
func siteHasName(name string) bool {
	nginx, _ := filepath.Glob("/etc/nginx/conf.d/otono-*.conf")
	apache, _ := filepath.Glob("/etc/httpd/conf.d/otono-*.conf")
	for _, p := range append(nginx, apache...) {
		if p == autoconfigConf {
			continue
		}
		raw, _ := os.ReadFile(p)
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(strings.TrimSuffix(strings.TrimSpace(line), ";"))
			if len(f) > 1 && (f[0] == "server_name" || strings.EqualFold(f[0], "ServerName") || strings.EqualFold(f[0], "ServerAlias")) {
				for _, n := range f[1:] {
					if strings.ToLower(n) == name {
						return true
					}
				}
			}
		}
	}
	return false
}

// sslHostname gets a certificate for the mail hostname from the panel's CA. It lands in
// /etc/otono/ssl/_hostname.crt (hostCertFile), where hostCert picks it as the main mail certificate.
func sslHostname(payload map[string]any) (map[string]any, error) {
	host := mailHostname()
	if !publicHostname(host) {
		return nil, fmt.Errorf("the mail hostname %q is not a public name: set the server hostname first", host)
	}
	if !nginxFront() && currentStack() != "apache" && currentStack() != "lsws" {
		return nil, errors.New("needs NGINX or Apache on port 80 to answer the certificate check")
	}
	if siteHasName(host) {
		return nil, fmt.Errorf("a site is named %s: issue that site's certificate instead (the hostname check would go to the site)", host)
	}
	current := hostCert(panelCerts("/etc/otono/ssl"), host, nil)
	if current != nil && time.Until(current.notAfter) > 30*24*time.Hour {
		return map[string]any{"hostname": host, "notAfter": current.notAfter.Format(time.RFC3339), "note": "the current certificate is valid; it is renewed automatically"}, nil
	}
	email := str(payload, "email")
	if !validMailAddress(email) {
		email = "hostmaster@" + host
	}
	staging, _ := payload["staging"].(bool)
	ca, removeEAB, err := acmeServerArgsFor(payload, staging, hostCertFile)
	if err != nil {
		return nil, err
	}
	defer removeEAB()
	if err := ensureACMERoot(); err != nil {
		return nil, err
	}
	if err := ensureHostnameCheck(); err != nil {
		return nil, err
	}
	// --force-renewal: an existing lineage that is not trusted (a staging CA) would otherwise be kept.
	args := append([]string{"certonly", "--webroot", "-w", acmeRoot, "-d", host, "--cert-name", hostCertFile, "--non-interactive", "--agree-tos", "-m", email, "--force-renewal"}, ca...)
	if out, err := exec.Command("certbot", args...).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("certbot: %s", strings.TrimSpace(string(out)))
	}
	if err := hostCertInstall(); err != nil {
		return nil, err
	}
	c := hostCert(panelCerts("/etc/otono/ssl"), host, nil)
	if c == nil {
		return nil, errors.New("certificate issued but not trusted by this system (a staging or private CA?): mail keeps its current one")
	}
	go func() {
		if err := mailTLSSync(); err != nil {
			log.Printf("mail tls: %v", err)
		}
	}()
	return map[string]any{"hostname": host, "notAfter": c.notAfter.Format(time.RFC3339)}, nil
}

// mustRead returns the file's content, or nil when it cannot be read.
func mustRead(path string) []byte { raw, _ := os.ReadFile(path); return raw }

// hostCertInstall copies certbot's current hostname certificate into /etc/otono/ssl.
func hostCertInstall() error {
	mailTLSMu.Lock()
	defer mailTLSMu.Unlock()
	live := "/etc/letsencrypt/live/" + hostCertFile + "/"
	if !fileExists(live + "fullchain.pem") {
		return nil
	}
	changed := false
	for _, f := range [][3]string{{live + "privkey.pem", "/etc/otono/ssl/" + hostCertFile + ".key", "0600"}, {live + "fullchain.pem", "/etc/otono/ssl/" + hostCertFile + ".crt", "0644"}} {
		mode := os.FileMode(0600)
		if f[2] == "0644" {
			mode = 0644
		}
		ch, err := copyIfChanged(f[0], f[1], mode)
		if err != nil {
			return err
		}
		changed = changed || ch
		_ = exec.Command("chcon", "-t", "cert_t", f[1]).Run()
	}
	if changed { // Apache's catch-all TLS host serves it too (webstack.go)
		if err := apacheHostCertChanged(); err != nil {
			log.Printf("hostname certificate: catch-all TLS host: %v", err)
		}
		// Radicale (deploy/radicale.sh) gets the certificate from systemd at start only.
		_ = exec.Command("systemctl", "try-restart", "radicale").Run()
		go radicaleFollows()
	}
	return panelCertInstall(live)
}

// panelCertDir holds the hostname certificate for the panel ports (2087, 2083), which
// prefer it to their self-signed one (internal/api/paneltls.go): browsers then trust the
// panel at https://<hostname>:2087. Root owns the folder; otonod reads it through its group.
const panelCertDir = "/etc/otono/panel-tls"

// panelCertInstall copies the hostname certificate there when it changed.
func panelCertInstall(live string) error {
	group, err := user.Lookup("otono")
	if err != nil {
		return nil // no panel on this node
	}
	gid, _ := strconv.Atoi(group.Gid)
	if err := os.MkdirAll(panelCertDir, 0750); err != nil {
		return err
	}
	if err := os.Chown(panelCertDir, 0, gid); err != nil {
		return err
	}
	_ = os.Chmod(panelCertDir, 0750)
	for _, f := range [][2]string{{live + "privkey.pem", panelCertDir + "/hostname.key"}, {live + "fullchain.pem", panelCertDir + "/hostname.crt"}} {
		changed, err := copyIfChanged(f[0], f[1], 0640)
		if err != nil {
			return err
		}
		if changed {
			if err := os.Chown(f[1], 0, gid); err != nil {
				return err
			}
		}
	}
	return nil
}

// hostCertRenew renews the hostname certificate (hourly, from main) when certbot issued it and
// it ends within 30 days; one try a day, as a failed check counts against the CA's limits.
func hostCertRenew() {
	host := mailHostname()
	if !publicHostname(host) || !fileExists("/etc/letsencrypt/renewal/"+hostCertFile+".conf") {
		return
	}
	_, notAfter, err := certificateInfo(mustRead("/etc/letsencrypt/live/" + hostCertFile + "/fullchain.pem"))
	if err == nil && time.Until(notAfter) < 30*24*time.Hour {
		mark := "/var/lib/otono/hostcert-renew"
		if info, err := os.Stat(mark); err != nil || time.Since(info.ModTime()) > 23*time.Hour {
			_ = os.WriteFile(mark, nil, 0600)
			_ = ensureACMERoot()
			_ = ensureHostnameCheck()
			if out, err := exec.Command("certbot", "renew", "--cert-name", hostCertFile, "--non-interactive").CombinedOutput(); err != nil {
				log.Printf("hostname certificate renewal: %s", lastLines(string(out), 2))
			}
		}
	}
	webStackMu.RLock() // a changed certificate reloads Apache: not during a stack switch
	if err := hostCertInstall(); err != nil {
		log.Printf("hostname certificate: %v", err)
	} // also picks up renewals by certbot's own timer
	webStackMu.RUnlock()
}

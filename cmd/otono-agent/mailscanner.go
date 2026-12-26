package main

// MailScanner as an optional mail engine (server-wide, admin). Postfix holds every incoming
// message (a HOLD line in the panel's header_checks table); MailScanner takes it from the hold
// queue, scans it with SpamAssassin (in-process) and ClamAV (clamd, when running), and puts it
// in the incoming queue. The content filter (BoxTrapper, mailing lists, the diagnostic inbox)
// still runs after it, and the panel's Mail filtering acts on MailScanner's results (score in
// X-Spam-Status, viruses marked X-<org>-MailScanner). The SpamAssassin and ClamAV milters are off
// while it is on (they would scan twice); turning it off restores them.
//
// Installed from the pinned upstream RPM (sha256 checked) and the modules it needs: from the
// distribution where packaged, else from pinned CPAN releases (pure Perl, sha256 checked,
// built without a compiler). MailScanner's own ms-configure is not run.

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// pinnedDownload is a file fetched from a fixed URL and checked against a fixed sha256.
type pinnedDownload struct {
	name, url, sha256 string
	max               int64
}

var (
	msRPM = pinnedDownload{"MailScanner-5.5.3-2.rhel.noarch.rpm", "https://github.com/MailScanner/v5/releases/download/5.5.3-2/MailScanner-5.5.3-2.rhel.noarch.rpm", "20cfac6626ffba7245fc7ea75fc44591f03ed0323c853d350f79e4868f06a6b8", 8 << 20}
	// Not packaged for EL10: pure-Perl CPAN releases.
	msCPAN = []struct {
		module string
		dl     pinnedDownload
	}{
		{"Sys::Hostname::Long", pinnedDownload{"Sys-Hostname-Long-1.5.tar.gz", "https://cpan.metacpan.org/authors/id/S/SC/SCOTT/Sys-Hostname-Long-1.5.tar.gz", "e9186df3706a877efd6149f2c711d6cf87dd6cf72f6ab935ba8121b225b265cb", 2 << 20}},
		{"Sys::SigAction", pinnedDownload{"Sys-SigAction-0.24.tar.gz", "https://cpan.metacpan.org/authors/id/L/LB/LBAXTER/Sys-SigAction-0.24.tar.gz", "e04c9a7fdf745d3e9cd9e8b2d5a46d826ba958c5e1e0c48b3cd132bb15396255", 2 << 20}},
		{"Convert::TNEF", pinnedDownload{"Convert-TNEF-0.18.tar.gz", "https://cpan.metacpan.org/authors/id/D/DO/DOUGW/Convert-TNEF-0.18.tar.gz", "9df692e7e90536c28edea2c09ec4c45ac49af789fb2863248cc723210c785403", 2 << 20}},
	}
	// Modules MailScanner uses that the distribution (with EPEL and CRB) packages.
	msRepoModules = []string{"Archive::Tar", "Archive::Zip", "Compress::Zlib", "Compress::Raw::Zlib", "Convert::BinHex", "Date::Parse", "DBD::SQLite", "DBI",
		"Digest::HMAC", "Digest::MD5", "Digest::SHA1", "ExtUtils::MakeMaker", "File::Temp", "Filesys::Df", "Getopt::Long", "HTML::Entities", "HTML::Parser",
		"HTML::TokeParser", "IO::Stringy", "Mail::Header", "Mail::Internet", "Math::BigInt", "MIME::Base64", "MIME::Parser", "MIME::QuotedPrint", "MIME::Tools",
		"Net::CIDR", "Net::DNS", "Net::IP", "OLE::Storage_Lite", "Pod::Simple", "Storable", "Time::HiRes", "Sys::Syslog", "Encode::Detect", "Mail::SPF",
		"Mail::DKIM", "NetAddr::IP", "URI", "IO::String", "Mail::SpamAssassin"}
	msStatePath = "/var/lib/otono/mailscanner/state.json"
	msWorkDir   = "/var/lib/otono/mailscanner"
)

const (
	msConf          = "/etc/MailScanner/MailScanner.conf"
	msDefaults      = "/etc/MailScanner/defaults"
	msSAConf        = "/etc/MailScanner/spamassassin.conf"
	msBayesPath     = "/var/spool/MailScanner/spamassassin/bayes" // SpamAssassin User State Dir + bayes_ prefix
	msInfectedValue = "Found to be infected"
	msUnit          = "mailscanner"
	msHoldLine      = "/^Received:/ HOLD"
)

var errMSHold = errors.New("MailScanner uses the hold queue: holding and releasing mail are not available while it is on (released mail would skip the scan)")

// msState is state.json: whether MailScanner is the engine, and what to restore when it goes off.
type msState struct {
	Engine     bool      `json:"engine"`
	SpamMilter bool      `json:"spamMilter"` // milters on before MailScanner: put back when it goes off
	ClamMilter bool      `json:"clamMilter"`
	Disabling  bool      `json:"disabling"` // a switch-off not finished yet (msReconcile finishes it)
	Since      time.Time `json:"since"`
}

var msTask struct {
	sync.Mutex
	busy             bool
	step, lastErr    string
	started, lastEnd time.Time
	lint             string
}

var msStateCache struct {
	sync.Mutex
	s  msState
	ok bool
}

// msLoadState: a missing file is "off"; a file that cannot be read keeps the last good state
// (or, before any, whether Postfix holds mail for MailScanner), so mail is not let through unscanned.
func msLoadState() msState {
	var s msState
	raw, err := readNoFollow(msStatePath) // nil, nil when missing
	if err == nil && raw != nil {
		err = json.Unmarshal(raw, &s)
	}
	msStateCache.Lock()
	defer msStateCache.Unlock()
	if err != nil {
		log.Printf("mailscanner: state file: %v", err)
		if msStateCache.ok {
			return msStateCache.s
		}
		return msState{Engine: msHolding()}
	}
	msStateCache.s, msStateCache.ok = s, true
	return s
}

// msSaveState writes the state file (atomically).
func msSaveState(s msState) error {
	if err := os.MkdirAll(msWorkDir, 0700); err != nil {
		return err
	}
	raw, _ := json.Marshal(s)
	return writeFileAtomic(msStatePath, raw, 0600)
}

// msInfected: MailScanner marked the message infected (X-<org>-MailScanner: Found to be infected).
// A sender can only fake this onto its own mail, which then lands in quarantine.
func msInfected(message string) bool {
	h, _ := scanHeaders(message)
	for name, value := range h {
		if strings.HasPrefix(name, "x-") && strings.HasSuffix(name, "-mailscanner") && strings.Contains(value, msInfectedValue) {
			return true
		}
	}
	return false
}

// mailScannerEngine: MailScanner takes the incoming mail (the hold line belongs in header_checks).
func mailScannerEngine() bool { return msLoadState().Engine }

// msScored: mail may still carry MailScanner's results (on, or held mail draining while it turns off).
func msScored() bool { s := msLoadState(); return s.Engine || s.Disabling }

// msStep sets the progress text the status op shows.
func msStep(s string) { msTask.Lock(); msTask.step = s; msTask.Unlock() }

// ---- settings ----

// MailScanner only scans and labels: every message is delivered on to the panel's Mail filtering
// (the content filter), whose policies, log, quarantine, learning and lists then apply.
type msSettings struct {
	OrgName       string `json:"orgName"`
	VirusScanning bool   `json:"virusScanning"`
}

var (
	msOrgRE   = regexp.MustCompile(`^[A-Za-z0-9-]{1,30}$`)
	msKeyNorm = strings.NewReplacer(" ", "", "\t", "", "_", "", "-", "")
)

// validMSSettings: the organisation name becomes part of header names, so its characters are limited.
func validMSSettings(s msSettings) error {
	if !msOrgRE.MatchString(s.OrgName) {
		return errors.New("organisation name: 1 to 30 letters, digits or dashes")
	}
	return nil
}

// msConfGet reads "Key = value" settings (keys compared as MailScanner does: case, spaces,
// dashes and underscores ignored); the first uncommented one wins.
func msConfGet(text string, keys ...string) map[string]string {
	want := map[string]string{}
	for _, k := range keys {
		want[strings.ToLower(msKeyNorm.Replace(k))] = k
	}
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(t, "=")
		if !ok {
			continue
		}
		if orig, ok := want[strings.ToLower(msKeyNorm.Replace(k))]; ok {
			if _, seen := out[orig]; !seen {
				out[orig] = strings.TrimSpace(v)
			}
		}
	}
	return out
}

// msConfSet replaces each key's first uncommented line, drops later duplicates and appends
// missing keys. Values are single-line.
func msConfSet(text string, values [][2]string) (string, error) {
	idx := map[string]int{}
	for i, kv := range values {
		if strings.ContainsAny(kv[1], "\r\n\x00") || strings.ContainsAny(kv[0], "=\r\n") {
			return "", fmt.Errorf("invalid value for %s", kv[0])
		}
		idx[strings.ToLower(msKeyNorm.Replace(kv[0]))] = i
	}
	done := map[int]bool{}
	lines := []string{}
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		t := strings.TrimSpace(line)
		if t != "" && t[0] != '#' {
			if k, _, ok := strings.Cut(t, "="); ok {
				if i, hit := idx[strings.ToLower(msKeyNorm.Replace(k))]; hit {
					if done[i] {
						continue
					}
					done[i] = true
					lines = append(lines, values[i][0]+" = "+values[i][1])
					continue
				}
			}
		}
		lines = append(lines, line)
	}
	for i, kv := range values {
		if !done[i] {
			lines = append(lines, kv[0]+" = "+kv[1])
		}
	}
	return strings.Join(lines, "\n") + "\n", nil
}

// msReadSettings reads the organisation name and the virus switch from MailScanner.conf.
// An unset or default name becomes this server's short host name.
func msReadSettings() msSettings {
	raw, _ := os.ReadFile(msConf)
	v := msConfGet(string(raw), "%org-name%", "Virus Scanning")
	s := msSettings{OrgName: v["%org-name%"], VirusScanning: strings.EqualFold(v["Virus Scanning"], "yes")}
	if !msOrgRE.MatchString(s.OrgName) || s.OrgName == "yoursite" {
		host, _ := os.Hostname()
		s.OrgName = strings.Trim(regexp.MustCompile(`[^A-Za-z0-9-]+`).ReplaceAllString(strings.Split(host, ".")[0], "-"), "-")
		if !msOrgRE.MatchString(s.OrgName) {
			s.OrgName = "mail"
		}
	}
	return s
}

// msPinned lists the options the panel sets itself; the Config page shows them as fixed.
func msPinned(s msSettings, scanners string) [][2]string {
	yes := map[bool]string{true: "yes", false: "no"}
	return [][2]string{
		{"%org-name%", s.OrgName},
		{"Run As User", "postfix"}, {"Run As Group", "postfix"},
		{"Incoming Queue Dir", "/var/spool/postfix/hold"}, {"Outgoing Queue Dir", "/var/spool/postfix/incoming"},
		{"MTA", "postfix"}, {"Sendmail", "/usr/sbin/sendmail"}, {"Sendmail2", "/usr/sbin/sendmail"},
		{"Incoming Work Group", msWorkGroup()}, {"Incoming Work Permissions", "0660"},
		{"Quarantine User", "postfix"}, {"Quarantine Group", "mtagroup"}, {"Quarantine Permissions", "0660"},
		{"Virus Scanning", yes[s.VirusScanning]}, {"Virus Scanners", scanners}, {"Clamd Socket", clamdSock},
		{"Use SpamAssassin", "yes"}, {"SpamAssassin User State Dir", "/var/spool/MailScanner/spamassassin"},
		// Its report goes in X-Spam-Status (score=…), which the panel's filter reads; a sender's own
		// is removed by header_checks and replaced here. Actions belong to the panel's policies.
		// Every message carries the report (score=), and MailScanner itself never calls anything spam.
		{"Spam Header", "X-Spam-Status:"}, {"Multiple Headers", "replace"}, {"Detailed Spam Report", "yes"}, {"Always Include SpamAssassin Report", "yes"},
		{"Required SpamAssassin Score", "999"}, {"High SpamAssassin Score", "1000"}, {"Max SpamAssassin Timeouts", "0"}, {"Spam Actions", "deliver"}, {"High Scoring Spam Actions", "deliver"}, {"Non Spam Actions", "deliver"},
		// Big messages are scored on their first 200k, not skipped (padding would get spam past).
		{"Max Spam Check Size", "20000k"}, {"Max SpamAssassin Size", "200k"},
		// Viruses: the attachment is removed and the message delivered marked (the panel quarantines
		// it); MailScanner keeps the original in its quarantine, outgoing mail included.
		{"Deliver Cleaned Messages", "yes"}, {"Still Deliver Silent Viruses", "yes"}, {"Quarantine Infections", "yes"}, {"Infected Header Value", msInfectedValue},
		// Outgoing mail is held too, after OpenDKIM signed it: nothing may change the body or the
		// subject (DKIM would fail), and no notices go to senders (forged ones get backscatter).
		{"Sign Clean Messages", "no"}, {"Highlight Phishing Fraud", "no"}, {"Find Phishing Fraud", "no"}, {"Use TNEF Contents", "no"},
		// Attachment rules are the panel's (Mail filtering); MailScanner's would also cut outgoing mail.
		{"Dangerous Content Scanning", "no"}, {"Send Notices", "no"},
		{"Allow IFrame Tags", "yes"}, {"Allow Form Tags", "yes"}, {"Allow Script Tags", "yes"}, {"Allow WebBugs", "yes"}, {"Allow Object Codebase Tags", "yes"},
		{"Virus Modify Subject", "no"}, {"Disarmed Modify Subject", "no"}, {"Spam Modify Subject", "no"}, {"High Scoring Spam Modify Subject", "no"}, {"Phishing Modify Subject", "no"},
		{"Notify Senders", "no"},
	}
}

// msWriteConf sets the Postfix wiring and the chosen settings. keep says to leave Virus
// Scanners as it is (at agent start clamd may still be loading).
func msWriteConf(s msSettings, keep bool) error {
	raw, err := os.ReadFile(msConf)
	if err != nil {
		return err
	}
	scanners := "none"
	if s.VirusScanning && unitActive("clamd@scan") {
		scanners = "clamd"
	}
	if v := msConfGet(string(raw), "Virus Scanners")["Virus Scanners"]; keep && v != "" {
		scanners = v
	}
	text, err := msConfSet(string(raw), msPinned(s, scanners))
	if err != nil {
		return err
	}
	if err := writeFileAtomic(msConf, []byte(text), 0644); err != nil {
		return err
	}
	// MailScanner's SpamAssassin settings name its headers after the organisation (the lint checks it).
	if sa, err := os.ReadFile(msSAConf); err == nil {
		fixed := msSAHeaderRE.ReplaceAllString(string(sa), "${1} X-"+s.OrgName+"-MailScanner")
		if fixed != string(sa) {
			if err := writeFileAtomic(msSAConf, []byte(fixed), 0644); err != nil {
				return err
			}
		}
	}
	return msSetDefaults("")
}

// msSetDefaults: ms_cron_check=0 always (the hourly cron would start MailScanner outside
// systemd); run_mailscanner set to run unless run is "" (ms-init start needs 1; its stop does
// nothing with 0, so 0 is written after stopping).
func msSetDefaults(run string) error {
	def, err := os.ReadFile(msDefaults)
	if err != nil {
		return err
	}
	want := map[string]string{"ms_cron_check": "0"}
	if run != "" {
		want["run_mailscanner"] = run
	}
	lines := strings.Split(strings.TrimRight(string(def), "\n"), "\n")
	for i, l := range lines {
		if k, _, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			if v, hit := want[k]; hit {
				lines[i] = k + "=" + v
				delete(want, k)
			}
		}
	}
	for k, v := range want {
		lines = append(lines, k+"="+v)
	}
	return writeFileAtomic(msDefaults, []byte(strings.Join(lines, "\n")+"\n"), 0644)
}

// msStop stops and disables the unit, then keeps ms-init from starting it again.
func msStop() {
	stopUnits([]string{msUnit})
	if err := msSetDefaults("0"); err != nil {
		log.Printf("mailscanner: defaults: %v", err)
	}
}

// msHeaderChecks puts the header_checks table in line with Mail filtering and the state.
func msHeaderChecks() error {
	mailScanCfgMu.Lock()
	defer mailScanCfgMu.Unlock()
	return headerChecksSetup(loadScanConfig().Enabled)
}

// msUsesClamd: MailScanner is configured to scan with clamd, so without clamd it holds all mail.
func msUsesClamd() bool {
	raw, _ := os.ReadFile(msConf)
	return msScored() && msConfGet(string(raw), "Virus Scanners")["Virus Scanners"] == "clamd"
}

// ---- install ----

// msFetch downloads a pinned file into dir and checks its hash.
func msFetch(ctx context.Context, d pinnedDownload, dir string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.url, nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 || r.URL.Scheme != "https" {
			return errors.New("redirect refused")
		}
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", d.name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: HTTP %d", d.name, resp.StatusCode)
	}
	target := filepath.Join(dir, d.name)
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return "", err
	}
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, hash), io.LimitReader(resp.Body, d.max+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", fmt.Errorf("download %s: %w", d.name, err)
	}
	if n > d.max {
		return "", fmt.Errorf("download %s: too large", d.name)
	}
	if hex.EncodeToString(hash.Sum(nil)) != d.sha256 {
		_ = os.Remove(target)
		return "", fmt.Errorf("%s: checksum does not match the pinned release", d.name)
	}
	return target, nil
}

// msExtract unpacks a CPAN tarball: regular files and folders under one top folder only.
func msExtract(archive, dir string) (string, error) {
	f, err := os.Open(archive)
	if err != nil {
		return "", err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	tr := tar.NewReader(io.LimitReader(gz, 64<<20))
	top := ""
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		name := path.Clean(strings.TrimPrefix(h.Name, "./"))
		if name == "." || strings.HasPrefix(name, "/") || name == ".." || strings.HasPrefix(name, "../") || strings.Contains(name, "/../") {
			return "", fmt.Errorf("unsafe entry %q", h.Name)
		}
		first, _, _ := strings.Cut(name, "/")
		if top == "" {
			top = first
		}
		if first != top {
			return "", fmt.Errorf("unexpected entry %q", h.Name)
		}
		target := filepath.Join(dir, filepath.FromSlash(name))
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0700); err != nil {
				return "", err
			}
		case tar.TypeReg:
			if h.Size > 16<<20 {
				return "", fmt.Errorf("%s is too large", name)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
				return "", err
			}
			out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return "", err
			}
			_, err = io.Copy(out, io.LimitReader(tr, h.Size))
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return "", err
			}
		case tar.TypeXGlobalHeader:
		default:
			return "", fmt.Errorf("unexpected entry type in %q", h.Name)
		}
	}
	if top == "" {
		return "", errors.New("empty archive")
	}
	return filepath.Join(dir, top), nil
}

// perlHas reports whether root's perl can load the module.
func perlHas(module string) bool { return exec.Command("perl", "-M"+module, "-e", "1").Run() == nil }

// msMissingRepos: of the repositories the Perl modules come from, those not in
// `dnf repolist --enabled` output (first column is the repository id).
func msMissingRepos(repolist string) []string {
	enabled := map[string]bool{}
	for _, line := range strings.Split(repolist, "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			enabled[f[0]] = true
		}
	}
	missing := []string{}
	for _, id := range []string{"epel", "crb"} {
		if !enabled[id] {
			missing = append(missing, id)
		}
	}
	return missing
}

// msInstall installs what is missing: Perl modules from the distribution, the pinned CPAN
// modules, then the pinned MailScanner RPM.
func msInstall(ctx context.Context) error {
	msStep("installing Perl modules from the distribution")
	missing := []string{}
	for _, m := range msRepoModules {
		if !perlHas(m) {
			missing = append(missing, "perl("+m+")")
		}
	}
	if !fileExists("/usr/bin/make") {
		missing = append(missing, "make")
	}
	if len(missing) > 0 {
		out, _ := outFor(time.Minute, "dnf", "repolist", "--enabled")
		if repos := msMissingRepos(string(out)); len(repos) > 0 {
			return fmt.Errorf("enable the %s repositories first (dnf), MailScanner needs Perl modules from them", strings.Join(repos, " and "))
		}
		if _, err := dnfGuarded(10*time.Minute, scannerInstallSections, append([]string{"install"}, missing...)...); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(msWorkDir, 0700); err != nil {
		return err
	}
	build, err := os.MkdirTemp(msWorkDir, "build-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(build)
	for _, c := range msCPAN {
		if perlHas(c.module) {
			continue
		}
		msStep("building " + c.module + " (CPAN)")
		archive, err := msFetch(ctx, c.dl, build)
		if err != nil {
			return err
		}
		src, err := msExtract(archive, build)
		if err != nil {
			return fmt.Errorf("%s: %w", c.dl.name, err)
		}
		for _, step := range [][]string{{"perl", "Makefile.PL", "INSTALLDIRS=site"}, {"make"}, {"make", "install"}} {
			// umask 022: the agent's 0077 would leave the installed module unreadable to MailScanner (user postfix).
			cmd := exec.CommandContext(ctx, "/bin/sh", append([]string{"-c", `umask 022 && exec "$@"`, "sh"}, step...)...)
			cmd.Dir, cmd.Env, cmd.WaitDelay = src, append(os.Environ(), "PERL_MM_USE_DEFAULT=1"), 10*time.Second
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("%s: %s: %s", c.module, strings.Join(step, " "), lastLines(string(out), 3))
			}
		}
		if exec.Command("runuser", "-u", "postfix", "--", "perl", "-M"+c.module, "-e", "1").Run() != nil {
			return fmt.Errorf("%s does not load for user postfix after installing", c.module)
		}
	}
	if exec.Command("rpm", "-q", "--quiet", "MailScanner").Run() != nil {
		msStep("installing MailScanner " + msRPM.name)
		rpm, err := msFetch(ctx, msRPM, build)
		if err != nil {
			return err
		}
		_ = os.Chmod(build, 0755) // dnf reads the file as root; the folder stays private to root otherwise
		if _, err := dnfGuarded(10*time.Minute, scannerInstallSections, "install", rpm); err != nil {
			return err
		}
	}
	return nil
}

// ---- on / off ----

// msWorkGroup: MailScanner's children keep only this one extra group. virusgroup (ClamAV's
// packages) lets them reach clamd's socket and lets clamd (clamscan) read the work files.
func msWorkGroup() string {
	if exec.Command("getent", "group", "virusgroup").Run() == nil {
		return "virusgroup"
	}
	return "mtagroup"
}

// msPrepare: groups, folders and the configuration; the lint must pass.
func msPrepare(s msSettings) error {
	msStep("configuring MailScanner")
	for _, g := range [][2]string{{"mtagroup", "postfix"}, {"virusgroup", "postfix"}} {
		if exec.Command("getent", "group", g[0]).Run() != nil || exec.Command("id", g[1]).Run() != nil {
			continue
		}
		if out, err := exec.Command("usermod", "-aG", g[0], g[1]).CombinedOutput(); err != nil {
			return fmt.Errorf("usermod %s: %s", g[1], strings.TrimSpace(string(out)))
		}
	}
	for _, d := range []string{"incoming", "quarantine", "spamassassin"} {
		p := "/var/spool/MailScanner/" + d
		if err := os.MkdirAll(p, 0770); err != nil {
			return err
		}
		group := "mtagroup"
		if d == "incoming" {
			group = msWorkGroup()
		}
		if out, err := exec.Command("chown", "postfix:"+group, p).CombinedOutput(); err != nil {
			return fmt.Errorf("chown %s: %s", p, strings.TrimSpace(string(out)))
		}
		_ = os.Chmod(p, 0770)
	}
	if err := msWriteConf(s, false); err != nil {
		return err
	}
	return msLint()
}

// msLint has MailScanner check its configuration; the output is kept for the page.
func msLint() error {
	msStep("checking the configuration (MailScanner --lint)")
	out, err := runFor(5*time.Minute, "/usr/sbin/MailScanner", "--lint")
	msTask.Lock()
	msTask.lint = truncate(out, 16<<10)
	msTask.Unlock()
	if bad := msLintBad.FindString(out); bad != "" {
		return fmt.Errorf("MailScanner --lint: %s", msLintAt.ReplaceAllString(strings.TrimSpace(bad), ""))
	}
	if err != nil {
		return fmt.Errorf("MailScanner --lint failed: %s", lastLines(out, 4))
	}
	return nil
}

var (
	// The last part is what Config.pm says about a value it cannot use (a ruleset that does not exist, a word
	// where a number belongs). An empty conf.d also gives a Config.pm line, which is no fault.
	msLintBad    = regexp.MustCompile(`(?mi)^.*(can't locate |compilation failed|^error|syntax error|could not read|cannot find|(cannot|could not|error|invalid|does not exist|should be).* at \S*MailScanner/Config\.pm line \d).*$`)
	msLintAt     = regexp.MustCompile(` at \S+\.pm line \d+\.?$`) // where in its Perl code: no help to an administrator
	msRequeueRE  = regexp.MustCompile(`^Requeue: ([0-9A-Za-z]+)\.[0-9A-Za-z]+ to ([0-9A-Za-z]+)\s*$`)
	msSAHeaderRE = regexp.MustCompile(`(?m)^(envelope_sender_header|bayes_ignore_header)[ \t]+X-[A-Za-z0-9.-]+?-MailScanner`)
)

// msLintFailed: the lint output names a problem (MailScanner --lint exits 0 even then).
func msLintFailed(out string) bool { return msLintBad.MatchString(out) }

// msHeldCount: messages in Postfix's hold queue and the age of the oldest.
func msHeldCount() (int, time.Duration) {
	n, oldest := 0, time.Duration(0)
	_ = filepath.WalkDir("/var/spool/postfix/hold", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		n++
		if info, err := d.Info(); err == nil {
			if age := time.Since(info.ModTime()); age > oldest {
				oldest = age
			}
		}
		return nil
	})
	return n, oldest
}

// msEnable installs, configures and starts MailScanner, then moves the mail over: the state
// file first, then the hold line, then the milters off. A failure after the state is saved
// rolls everything back.
func msEnable(ctx context.Context, s msSettings) error {
	// MailScanner takes everything in the hold queue: mail an administrator held must be dealt with first.
	if n, _ := msHeldCount(); n > 0 && !mailScannerEngine() {
		return fmt.Errorf("%d messages are on hold in the mail queue: release or delete them first (MailScanner would deliver them)", n)
	}
	if loadScanConfig().Broken {
		return errScanConfigBroken
	}
	if err := msInstall(ctx); err != nil {
		return err
	}
	if err := msSELinux(); err != nil {
		return err
	} // before the lint, which has clamd scan a test file
	if err := msPrepare(s); err != nil {
		return err
	}
	prev := msLoadState()
	if !prev.Engine {
		prev = msState{SpamMilter: hasMilter(spamMilter), ClamMilter: hasMilter(clamMilter)}
	}
	msStep("starting MailScanner")
	if err := msUnitDropIn(); err != nil {
		return err
	}
	if err := msSetDefaults("1"); err != nil {
		return err
	}
	if err := startUnits([]string{msUnit}, 2*time.Minute); err != nil {
		msStop()
		return err
	}
	time.Sleep(3 * time.Second)
	if !unitActive(msUnit) {
		msStop()
		return fmt.Errorf("%s did not stay running", msUnit)
	}
	prev.Engine, prev.Disabling, prev.Since = true, false, time.Now().UTC()
	if err := msSaveState(prev); err != nil {
		msStop()
		return err
	}
	msStep("taking incoming mail through MailScanner")
	if err := ensureBoxtrapperTransport(); err != nil {
		return msRollback(prev, fmt.Errorf("mail filter transport: %w", err))
	}
	if err := msHeaderChecks(); err != nil {
		return msRollback(prev, fmt.Errorf("hold line: %w", err))
	}
	for _, m := range []string{spamMilter, clamMilter} {
		if err := setScannerMilter(m, false); err != nil {
			return msRollback(prev, err)
		}
	}
	if err := msFilter(true); err != nil {
		return msRollback(prev, fmt.Errorf("mail filtering: %w", err))
	}
	return nil
}

// msFilter turns Mail filtering on or off. It is one switch with MailScanner: nothing else changes
// Enabled in the filter's settings (docs/MAIL_FEATURES.md).
func msFilter(on bool) error {
	mailScanCfgMu.Lock()
	defer mailScanCfgMu.Unlock()
	cfg := loadScanConfig()
	if cfg.Broken { // filtering is paused, and a damaged file is never overwritten
		if on {
			return errScanConfigBroken
		}
		return nil
	}
	if cfg.Enabled == on {
		return nil
	}
	cfg.Enabled = on
	err := applyScanConfig(cfg)
	if err != nil && on { // msRollback puts the header checks back
		_ = junkFolderSetup(false)
		_ = learnSetup(false)
	}
	return err
}

// mailFilterOn: the mail filtering pages work, for the administrator and the accounts. With a damaged
// settings file they stay, so that the administrator sees why filtering is paused.
func mailFilterOn() bool {
	cfg := loadScanConfig()
	return mailScannerEngine() && (cfg.Enabled || cfg.Broken)
}

// msRollback undoes a failed switch-on and releases whatever was held meanwhile.
func msRollback(prev msState, cause error) error {
	prev.Engine = false
	_ = msSaveState(prev)
	if err := msHeaderChecks(); err != nil {
		log.Printf("mailscanner rollback: header checks: %v", err)
	}
	if err := ensureBoxtrapperTransport(); err != nil {
		log.Printf("mailscanner rollback: reinjection: %v", err)
	}
	msRestoreMilters(prev)
	msStop()
	_, _ = runFor(time.Minute, "postsuper", "-H", "ALL")
	return cause
}

// msRestoreMilters puts back the milters that were on before MailScanner, if their sockets exist.
func msRestoreMilters(prev msState) {
	if prev.SpamMilter && fileExists(spamSocket) {
		if err := setScannerMilter(spamMilter, true, spamLegacyMilter); err != nil {
			log.Printf("mailscanner: spam milter: %v", err)
		}
	}
	if prev.ClamMilter && fileExists(clamMilterSock) {
		if err := setScannerMilter(clamMilter, true); err != nil {
			log.Printf("mailscanner: clamav milter: %v", err)
		}
	}
}

// msDisable: no new mail is held and the milters come back; MailScanner gets up to two minutes
// to finish what is held, the rest is released. "disabling" stays in the state until the end, so
// an agent restart in between finishes the job (msReconcile).
func msDisable() error {
	prev := msLoadState()
	prev.Engine, prev.Disabling = false, true
	if err := msSaveState(prev); err != nil {
		return err
	}
	msStep("no longer holding incoming mail")
	if err := msHeaderChecks(); err != nil {
		return err
	}
	if err := ensureBoxtrapperTransport(); err != nil {
		log.Printf("mailscanner: reinjection: %v", err)
	}
	msRestoreMilters(prev)
	msStep("letting MailScanner finish the held mail")
	for end := time.Now().Add(2 * time.Minute); time.Now().Before(end) && unitActive(msUnit); time.Sleep(3 * time.Second) {
		if n, _ := msHeldCount(); n == 0 {
			break
		}
	}
	return msFinishDisable(prev)
}

// msFinishDisable stops MailScanner and releases what it left in hold (only its mail: holding
// is refused while it is on, and turning it on is refused while anything is held).
func msFinishDisable(prev msState) error {
	msStop()
	if n, _ := msHeldCount(); n > 0 {
		if out, err := runFor(time.Minute, "postsuper", "-H", "ALL"); err != nil {
			return fmt.Errorf("release held mail: %s", lastLines(out, 2))
		}
	}
	if err := msFilter(false); err != nil { // last: what MailScanner finished was still filtered
		return fmt.Errorf("mail filtering: %w", err)
	}
	prev.Disabling = false
	return msSaveState(prev)
}

// msPolicy: the distribution's SELinux policy confines MailScanner (mscan_t) for sendmail's
// queues; with Postfix it needs Postfix's queues, /etc/mail (SpamAssassin), Postfix's public
// socket (to wake the queue manager) and the capabilities it uses on queue files. Rules found by
// a permissive test run on AlmaLinux 10 (audit2allow); installed as a CIL module, no compiler.
const msPolicyName = "otono_mailscanner"

const msPolicy = `; Otono Panel: MailScanner (mscan_t) with Postfix's queues
(allow mscan_t etc_mail_t (dir (getattr open read search)))
(allow mscan_t etc_mail_t (file (getattr ioctl open read)))
(allow mscan_t postfix_master_t (unix_stream_socket (connectto)))
(allow mscan_t postfix_public_t (dir (search)))
(allow mscan_t postfix_public_t (sock_file (getattr write)))
(allow mscan_t postfix_spool_t (dir (add_name getattr open read remove_name search write)))
(allow mscan_t postfix_spool_t (file (create getattr ioctl lock open read rename setattr unlink write)))
(allow mscan_t self (capability (dac_override fowner fsetid)))
; ClamAV: MailScanner asks clamd, which reads the work files
(allow mscan_t antivirus_var_run_t (sock_file (getattr write)))
(allow mscan_t antivirus_t (unix_stream_socket (connectto)))
(allow antivirus_t mscan_spool_t (dir (getattr open read search)))
(allow antivirus_t mscan_spool_t (file (getattr open read)))
`

// msSELinux installs msPolicy unless SELinux is disabled or this version is loaded already.
func msSELinux() error {
	if out, _ := exec.Command("getenforce").Output(); strings.TrimSpace(string(out)) == "Disabled" || len(out) == 0 {
		return nil
	}
	path := filepath.Join(msWorkDir, msPolicyName+".cil")
	old, _ := os.ReadFile(path)
	list, _ := exec.Command("semodule", "-l").Output()
	if string(old) == msPolicy && strings.Contains("\n"+string(list), "\n"+msPolicyName+"\n") {
		return nil
	}
	msStep("installing the SELinux rules for MailScanner")
	if err := writeFileAtomic(path, []byte(msPolicy), 0600); err != nil {
		return err
	}
	if out, err := runFor(5*time.Minute, "semodule", "-i", path); err != nil {
		return fmt.Errorf("SELinux module: %s", lastLines(out, 3))
	}
	return nil
}

// msUnitDropIn: systemd restarts MailScanner when it dies (mail waits in hold until it runs).
func msUnitDropIn() error {
	dir := "/etc/systemd/system/" + msUnit + ".service.d"
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0755)
	body := "# Otono Panel: restart MailScanner when it stops unexpectedly.\n[Service]\nRestart=always\nRestartSec=10\n"
	if err := writeFileAtomic(dir+"/otono.conf", []byte(body), 0644); err != nil {
		return err
	}
	_ = os.Chmod(dir+"/otono.conf", 0644)
	_, err := runFor(30*time.Second, "systemctl", "daemon-reload")
	return err
}

// ---- agent op ----

// mail.mailscanner {action: status | enable {settings} | disable | settings {settings}} (admin).
func mailScannerOp(payload map[string]any) (map[string]any, error) {
	action := str(payload, "action")
	if action == "status" || action == "" {
		return msStatus(), nil
	}
	if action == "config" {
		return msConfigView(str(payload, "ruleset"))
	}
	var s msSettings
	if action == "enable" || action == "settings" {
		s = msReadSettings()
		if raw, ok := payload["settings"]; ok && raw != nil {
			b, _ := json.Marshal(raw)
			if err := json.Unmarshal(b, &s); err != nil {
				return nil, errors.New("invalid settings")
			}
		}
		if err := validMSSettings(s); err != nil {
			return nil, err
		}
	}
	changes, _ := payload["changes"].(map[string]any)
	switch action {
	case "enable", "disable":
	case "settings", "lint", "change":
		if !fileExists(msConf) {
			return nil, errors.New("MailScanner is not installed")
		}
	case "restart":
		if !mailScannerEngine() {
			return nil, errors.New("MailScanner is off: turn it on instead")
		}
	default:
		return nil, errors.New("unknown action")
	}
	if action == "change" { // refused at once, not in the background
		_, options, err := msOptionsNow()
		if err != nil {
			return nil, err
		}
		if _, err := msCheckChanges(options, changes); err != nil {
			return nil, err
		}
	}
	msTask.Lock()
	if msTask.busy {
		msTask.Unlock()
		return nil, errors.New("a MailScanner change is already running")
	}
	msTask.busy, msTask.started, msTask.lastErr, msTask.step = true, time.Now(), "", ""
	msTask.Unlock()
	go func() {
		var err error
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("internal error: %v", r)
			}
			msTask.Lock()
			msTask.busy, msTask.lastEnd, msTask.step = false, time.Now(), ""
			if err != nil {
				msTask.lastErr = err.Error()
			}
			msTask.Unlock()
		}()
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		switch action {
		case "enable":
			err = msEnable(ctx, s)
		case "disable":
			err = msDisable()
		case "lint":
			err = msLint()
		case "restart":
			err = msRestart()
		case "change":
			err = msChangeOptions(changes)
		case "settings":
			if err = msSELinux(); err == nil {
				err = msPrepare(s)
			}
			if err == nil && unitActive(msUnit) {
				if out, e := runFor(2*time.Minute, "systemctl", "restart", msUnit); e != nil {
					err = fmt.Errorf("restart: %s", lastLines(out, 2))
				}
			}
		}
	}()
	return msStatus(), nil
}

// msStatus: what the panel shows, including the running task and the hold queue.
func msStatus() map[string]any {
	ver, err := outFor(10*time.Second, "rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", "MailScanner")
	installed := err == nil
	held, oldest := msHeldCount()
	st := msLoadState()
	msTask.Lock()
	task := map[string]any{"busy": msTask.busy, "step": msTask.step, "error": msTask.lastErr, "lint": msTask.lint}
	if !msTask.lastEnd.IsZero() {
		task["finished"] = msTask.lastEnd.UTC()
	}
	msTask.Unlock()
	out := map[string]any{
		"installed": installed, "pinned": strings.TrimSuffix(strings.TrimPrefix(msRPM.name, "MailScanner-"), ".rhel.noarch.rpm"),
		"engine": st.Engine, "disabling": st.Disabling, "running": unitActive(msUnit), "holding": msHolding(),
		"held": held, "oldestHeldSeconds": int(oldest.Seconds()), "clamd": unitActive("clamd@scan"), "task": task,
	}
	if installed {
		out["version"] = strings.TrimSpace(string(ver))
		out["settings"] = msReadSettings()
		out["software"] = softwareNote("MailScanner", strings.TrimSpace(string(ver)), msTested)
	}
	return out
}

// reinjectOverrides: mail the content filter puts back (reinjectSock) was scanned on the way
// in; with MailScanner on, header checks there would hold and scan it a second time.
func reinjectOverrides() string {
	if mailScannerEngine() || msHolding() {
		return "no_address_mappings,no_header_body_checks"
	} // held mail must not be held again
	return "no_address_mappings"
}

// msHolding: Postfix's header_checks table carries the hold line.
func msHolding() bool {
	hc, _ := postconfValue("header_checks")
	body, _ := os.ReadFile(mailScanHChecks)
	return strings.Contains(hc, mailScanHChecks) && strings.Contains(string(body), msHoldLine)
}

// msReconcile (agent start): the hold line follows the state file, e.g. after a restart in the
// middle of turning MailScanner off. A hold line without MailScanner would keep all mail.
func msReconcile() {
	serverToolMu.Lock()
	defer serverToolMu.Unlock()
	st := msLoadState()
	// The reinjection port must skip header checks exactly while MailScanner is on, or reinjected
	// mail is held and scanned again until the hop limit bounces it. Before the hold line.
	// Also moves an older 127.0.0.1:2525 listener to the private socket.
	if master, err := os.ReadFile("/etc/postfix/master.cf"); err == nil && strings.Contains(string(master), "otono-boxtrapper") &&
		(!strings.Contains(string(master), "receive_override_options="+reinjectOverrides()+"\n") || !strings.Contains(string(master), "\notono-reinject unix") || !strings.Contains(string(master), "syslog_name="+reinjectName+"\n") || !strings.Contains(string(master), "-o "+dsnKeywords+"=") || !strings.Contains(string(master), "smtpd_relay_restrictions=permit_mynetworks,reject\n")) {
		if err := ensureBoxtrapperTransport(); err != nil {
			log.Printf("mailscanner: reinjection: %v", err)
		}
	}
	if st.Engine != msHolding() {
		if err := msHeaderChecks(); err != nil {
			log.Printf("mailscanner: hold line: %v", err)
		}
	}
	// The configuration MailScanner runs with may predate this version of the panel.
	// A restart during turning on: the unit may run without the switch, or the milters still be in.
	if !st.Engine && !st.Disabling && fileExists(msConf) {
		msStop()
	}
	if st.Engine {
		for _, m := range []string{spamMilter, clamMilter} {
			if hasMilter(m) {
				if err := setScannerMilter(m, false); err != nil {
					log.Printf("mailscanner: milter: %v", err)
				}
			}
		}
		if err := msSELinux(); err != nil {
			log.Printf("mailscanner: SELinux module: %v", err)
		}
		before, _ := os.ReadFile(msConf)
		if err := msWriteConf(msReadSettings(), true); err != nil {
			log.Printf("mailscanner: configuration: %v", err)
		} else if after, _ := os.ReadFile(msConf); string(after) != string(before) {
			if _, err := runFor(3*time.Minute, "systemctl", "restart", msUnit); err != nil {
				log.Printf("mailscanner: restart: %v", err)
			}
		}
	}
	if st.Disabling {
		msRestoreMilters(st)
		if err := msFinishDisable(st); err != nil {
			log.Printf("mailscanner: finishing switch-off: %v", err)
		}
	} else if !loadScanConfig().Broken && loadScanConfig().Enabled != st.Engine {
		// A restart during turning on, or an older panel, where the two were separate switches.
		log.Printf("mailscanner: mail filtering follows MailScanner: on=%v", st.Engine)
		if err := msFilter(st.Engine); err != nil {
			log.Printf("mailscanner: mail filtering: %v", err)
		}
	}
}

// msAlert: MailScanner is the engine but is not running, or mail waits in hold too long.
func msAlert() []map[string]any {
	st := msLoadState()
	if !st.Engine && msHolding() {
		return []map[string]any{{"kind": "mail_mailscanner", "message": "Postfix holds incoming mail for MailScanner, but MailScanner is off: turn it off again (Server configuration › MailScanner)"}}
	}
	if !st.Engine {
		return nil
	}
	if !unitActive(msUnit) {
		return []map[string]any{{"kind": "mail_mailscanner", "message": "MailScanner is not running: incoming mail waits in the hold queue"}}
	}
	if !msHolding() {
		return []map[string]any{{"kind": "mail_mailscanner", "message": "MailScanner is on, but Postfix does not hold incoming mail for it: mail is not scanned"}}
	}
	if msUsesClamd() && !unitActive("clamd@scan") {
		return []map[string]any{{"kind": "mail_mailscanner", "message": "ClamAV is not running: MailScanner keeps all mail in the hold queue until it runs again or MailScanner's virus scan is turned off"}}
	}
	if s := msReadSettings(); s.VirusScanning && unitActive("clamd@scan") {
		if raw, _ := os.ReadFile(msConf); msConfGet(string(raw), "Virus Scanners")["Virus Scanners"] == "none" {
			return []map[string]any{{"kind": "mail_mailscanner", "message": "MailScanner does not scan for viruses although ClamAV runs now: save the MailScanner settings to turn it on"}}
		}
	}
	if n, oldest := msHeldCount(); n > 0 && oldest > 15*time.Minute {
		return []map[string]any{{"kind": "mail_mailscanner", "message": fmt.Sprintf("%d messages wait in the hold queue, the oldest for %d minutes: MailScanner is not keeping up", n, int(oldest.Minutes()))}}
	}
	return nil
}

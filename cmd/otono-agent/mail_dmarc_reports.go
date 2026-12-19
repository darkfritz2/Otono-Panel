package main

// DMARC aggregate reports (RFC 7489, 7.2): other mail providers mail a zipped XML file per day
// about the messages they saw with a domain in From. A domain that turns reports on gets the
// address dmarc-reports@<domain>; the mail filter reads what arrives there and keeps the
// figures, never the mail. Anyone can send such a mail, so the figures are a hint, not proof.

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	dmarcLocal     = "dmarc-reports"
	dmarcMapPath   = "/etc/postfix/otono-dmarc"
	dmarcDir       = "/var/lib/otono-agent/dmarc"
	dmarcKeep      = 1000    // reports per domain
	dmarcXMLMax    = 2 << 20 // unpacked: a small zip can unpack to gigabytes
	dmarcRowsMax   = 500     // per report; shortcut: a bigger report keeps its first rows only
	dmarcKeepDays  = 400
	dmarcRowsShown = 5000
)

var dmarcMu sync.Mutex

// dmarcSlot: one report is read at a time. Reading costs far more than the mail is big, and
// anyone can send one, so it must not take the mail filter's slots.
var dmarcSlot = make(chan struct{}, 1)

type dmarcRow struct {
	IP          string `json:"ip"`
	Count       int64  `json:"count"`
	Disposition string `json:"disposition"`
	DKIM        string `json:"dkim"` // aligned result: pass or fail
	SPF         string `json:"spf"`
}

type dmarcReport struct {
	Org    string     `json:"org"`
	ID     string     `json:"id"`
	Domain string     `json:"domain"`
	Policy string     `json:"policy"`
	Begin  int64      `json:"begin"`
	End    int64      `json:"end"`
	Rows   []dmarcRow `json:"rows"`
}

// dmarcOp: mail.dmarc {action: status|enable|disable, domain}.
func dmarcOp(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	dmarcMu.Lock()
	defer dmarcMu.Unlock()
	on, err := dmarcDomains()
	if err != nil {
		return nil, err
	}
	switch str(payload, "action") {
	case "enable", "disable":
		enable := str(payload, "action") == "enable"
		if enable && (!hostedLocally(domain) || mailRoutingMode(domain) != "local") {
			return nil, errors.New("this server does not receive mail for the domain")
		}
		if enable {
			if taken, err := dmarcAddressTaken(domain); err != nil {
				return nil, err
			} else if taken {
				return nil, fmt.Errorf("the domain has a mailbox, a forwarder or a catch-all that takes mail for %s@%s", dmarcLocal, domain)
			}
		}
		on[domain] = enable
		lines := []string{}
		for d, enabled := range on {
			if enabled {
				lines = append(lines, dmarcLocal+"@"+d+" "+d+"/.otono-dmarc/")
			}
		}
		if err := acceptMailAddresses(dmarcMapPath, lines); err != nil {
			return nil, err
		}
		return map[string]any{"enabled": enable, "address": dmarcLocal + "@" + domain}, nil
	}
	reports, err := dmarcLoad(domain)
	if err != nil {
		return nil, err
	}
	return map[string]any{"enabled": on[domain], "address": dmarcLocal + "@" + domain, "reports": reports}, nil
}

// dmarcForget drops what is kept for a domain whose mail is removed.
func dmarcForget(domain string) {
	if !domainRE.MatchString(domain) {
		return
	}
	if _, err := dmarcOp(map[string]any{"action": "disable", "domain": domain}); err != nil {
		log.Printf("dmarc reports %s: %v", domain, err)
	}
	_ = os.RemoveAll(filepath.Join(dmarcDir, domain))
}

// dmarcAddressTaken: something of the customer's own receives the address, so it is not ours.
func dmarcAddressTaken(domain string) (bool, error) {
	// "@domain": its own catch-all, or that of the domain its mail is forwarded to.
	catchall, err := readMailMap(catchallPath)
	if err != nil || strings.Contains("\n"+catchall, "\n@"+domain+" ") || strings.Contains("\n"+catchall, "\n#@"+domain+" ") {
		return err == nil, err
	}
	for _, path := range []string{"/etc/postfix/otono-mailboxes", "/etc/postfix/otono-aliases"} {
		text, err := readMailMap(path)
		if err != nil {
			return false, err
		}
		for _, line := range strings.Split(text, "\n") {
			if f := strings.Fields(line); len(f) > 0 && strings.EqualFold(f[0], dmarcLocal+"@"+domain) {
				return true, nil
			}
		}
	}
	return false, nil
}

func dmarcDomains() (map[string]bool, error) {
	on := map[string]bool{}
	raw, err := os.ReadFile(dmarcMapPath)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if address, _, ok := strings.Cut(line, " "); ok {
			on[strings.TrimPrefix(address, dmarcLocal+"@")] = true
		}
	}
	return on, nil
}

// dmarcLoad returns the kept reports, newest first, with at most dmarcRowsShown rows in all.
func dmarcLoad(domain string) ([]dmarcReport, error) {
	entries, err := os.ReadDir(filepath.Join(dmarcDir, domain))
	if os.IsNotExist(err) {
		return []dmarcReport{}, nil
	}
	if err != nil {
		return nil, err
	}
	out, rows := []dmarcReport{}, 0
	for i := len(entries) - 1; i >= 0 && rows < dmarcRowsShown; i-- { // names start with the date
		var r dmarcReport
		raw, err := os.ReadFile(filepath.Join(dmarcDir, domain, entries[i].Name()))
		if err != nil || json.Unmarshal(raw, &r) != nil {
			continue
		}
		rows += len(r.Rows)
		out = append(out, r)
	}
	return out, nil
}

// dmarcCapture takes a message to dmarc-reports@domain. false: not such an address, so the
// message is delivered like any other. What is no report about this domain is dropped.
func dmarcCapture(domain, message string) bool {
	if on, err := dmarcDomains(); err != nil || !on[domain] {
		return false
	}
	// A mailbox of that name made after reports were turned on gets its mail.
	if taken, err := dmarcAddressTaken(domain); err != nil || taken {
		return false
	}
	select {
	case dmarcSlot <- struct{}{}:
		defer func() { <-dmarcSlot }()
	case <-time.After(3 * time.Second):
		log.Printf("dmarc report for %s dropped: too many at once", domain)
		return true
	}
	r, err := dmarcParse(message)
	if err == nil && r.Domain != domain && !strings.HasSuffix(r.Domain, "."+domain) {
		err = fmt.Errorf("it is about %s", r.Domain)
	}
	if err == nil {
		dmarcMu.Lock()
		defer dmarcMu.Unlock()
		err = dmarcStore(filepath.Join(dmarcDir, domain), r)
	}
	if err != nil {
		log.Printf("dmarc report for %s dropped: %v", domain, err)
	}
	return true
}

func dmarcStore(dir string, r dmarcReport) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(r.Org + "\x00" + r.ID)) // sent twice, kept once
	name := time.Unix(r.End, 0).UTC().Format("20060102") + "-" + hex.EncodeToString(sum[:8]) + ".json"
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
		return err
	}
	entries, _ := os.ReadDir(dir)
	oldest := time.Now().AddDate(0, 0, -dmarcKeepDays).UTC().Format("20060102")
	for i, e := range entries {
		if len(entries)-i > dmarcKeep || e.Name() < oldest {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
	return nil
}

// dmarcParse finds the report in a message: an XML file, plain, gzip or zip, as the body or an attachment.
func dmarcParse(message string) (dmarcReport, error) {
	m, err := mail.ReadMessage(strings.NewReader(message))
	if err != nil {
		return dmarcReport{}, err
	}
	var found []byte
	parts := 0
	var walk func(contentType, encoding string, body io.Reader, depth int)
	walk = func(contentType, encoding string, body io.Reader, depth int) {
		parts++
		if found != nil || depth > 4 || parts > 30 {
			return
		}
		kind, params, _ := mime.ParseMediaType(contentType)
		if strings.HasPrefix(kind, "multipart/") {
			mr := multipart.NewReader(body, params["boundary"])
			for {
				p, err := mr.NextRawPart()
				if err != nil {
					return
				}
				walk(p.Header.Get("Content-Type"), p.Header.Get("Content-Transfer-Encoding"), p, depth+1)
			}
		}
		switch strings.ToLower(strings.TrimSpace(encoding)) {
		case "base64":
			body = base64.NewDecoder(base64.StdEncoding, body)
		case "quoted-printable":
			body = quotedprintable.NewReader(body)
		}
		raw, err := io.ReadAll(io.LimitReader(body, dmarcXMLMax))
		if err != nil {
			return
		}
		if raw = dmarcUnpack(raw); bytes.Contains(raw, []byte("<feedback")) {
			found = raw
		}
	}
	walk(m.Header.Get("Content-Type"), m.Header.Get("Content-Transfer-Encoding"), m.Body, 0)
	if found == nil {
		return dmarcReport{}, errors.New("no report in the message")
	}
	return dmarcXML(found)
}

func dmarcUnpack(raw []byte) []byte {
	var r io.ReadCloser
	switch {
	case bytes.HasPrefix(raw, []byte{0x1f, 0x8b}):
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil
		}
		r = gz
	case bytes.HasPrefix(raw, []byte("PK")):
		z, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil || len(z.File) == 0 {
			return nil
		}
		if r, err = z.File[0].Open(); err != nil {
			return nil
		}
	default:
		return raw
	}
	defer r.Close()
	out, err := io.ReadAll(io.LimitReader(r, dmarcXMLMax))
	if err != nil {
		return nil
	}
	return out
}

// dmarcXML reads the parts one by one and stops at dmarcRowsMax records.
func dmarcXML(raw []byte) (dmarcReport, error) {
	var meta struct {
		Org   string `xml:"org_name"`
		ID    string `xml:"report_id"`
		Begin int64  `xml:"date_range>begin"`
		End   int64  `xml:"date_range>end"`
	}
	var policy struct {
		Domain string `xml:"domain"`
		P      string `xml:"p"`
	}
	r := dmarcReport{Rows: []dmarcRow{}}
	d := xml.NewDecoder(bytes.NewReader(raw))
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil } // the fields used are ASCII
	for records := 0; records < dmarcRowsMax; {
		token, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return r, err
		}
		start, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		switch start.Name.Local {
		case "report_metadata":
			err = d.DecodeElement(&meta, &start)
		case "policy_published":
			err = d.DecodeElement(&policy, &start)
		case "record":
			records++
			var rec struct {
				IP          string `xml:"row>source_ip"`
				Count       int64  `xml:"row>count"`
				Disposition string `xml:"row>policy_evaluated>disposition"`
				DKIM        string `xml:"row>policy_evaluated>dkim"`
				SPF         string `xml:"row>policy_evaluated>spf"`
			}
			if err = d.DecodeElement(&rec, &start); err != nil {
				break
			}
			ip, ipErr := netip.ParseAddr(strings.TrimSpace(rec.IP))
			if ipErr != nil || ip.Zone() != "" || rec.Count <= 0 || rec.Count > 1e9 {
				continue
			}
			r.Rows = append(r.Rows, dmarcRow{IP: ip.String(), Count: rec.Count, Disposition: dmarcWord(rec.Disposition, "none", "quarantine", "reject"),
				DKIM: dmarcWord(rec.DKIM, "pass", "fail"), SPF: dmarcWord(rec.SPF, "pass", "fail")})
		}
		if err != nil {
			return r, err
		}
	}
	now := time.Now()
	if meta.End <= 0 || time.Unix(meta.End, 0).After(now.Add(24*time.Hour)) || time.Unix(meta.End, 0).Before(now.AddDate(0, 0, -dmarcKeepDays)) {
		return r, errors.New("its dates are not usable")
	}
	r.Org, r.ID, r.Begin, r.End = clean(strings.TrimSpace(meta.Org), 100), clean(strings.TrimSpace(meta.ID), 200), meta.Begin, meta.End
	r.Domain, r.Policy = strings.ToLower(strings.TrimSpace(policy.Domain)), dmarcWord(policy.P, "none", "quarantine", "reject")
	if !domainRE.MatchString(r.Domain) {
		return r, errors.New("it names no domain")
	}
	slices.SortStableFunc(r.Rows, func(a, b dmarcRow) int { return int(b.Count - a.Count) })
	return r, nil
}

// dmarcWord returns s when it is one of the allowed words, or "".
func dmarcWord(s string, allowed ...string) string {
	if s = strings.ToLower(strings.TrimSpace(s)); slices.Contains(allowed, s) {
		return s
	}
	return ""
}

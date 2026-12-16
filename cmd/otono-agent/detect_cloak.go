package main

// Site-compromise detections, part 5 (optional): cloaking. detect.cloak fetches a site's
// home page twice, as a browser and as Googlebot, and reports spam words or a foreign
// redirect that only the crawler gets. The connection is pinned to this server
// (127.0.0.1): a redirect or a DNS answer can never send the request elsewhere.

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Words of the spam that hacked sites show search engines (our own list).
var cloakWords = []string{"viagra", "cialis", "casino", "porn", "payday loan", "replica watches", "slot gacor", "judi online", "togel", "bokep", "escort service", "online pharmacy", "betting"}

// cloakFetch gets one page through 127.0.0.1 and returns status, Location and up to 2 MB of body.
func cloakFetch(domain, agent string) (int, string, string, error) {
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		// Only the web ports: a redirect to http://site:3306/ must not reach a local service.
		if port != "80" && port != "443" {
			return nil, errors.New("cloak: port " + port + " not followed")
		}
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", port))
	}
	client := &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{DialContext: dial, DisableKeepAlives: true,
			// Our own server on loopback: the site's certificate may be self-signed.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Follow http->https and www on the same site only; report anything else.
			host := strings.TrimPrefix(req.URL.Hostname(), "www.")
			if len(via) >= 3 || host != strings.TrimPrefix(domain, "www.") ||
				(req.URL.Scheme != "http" && req.URL.Scheme != "https") ||
				(req.URL.Port() != "" && req.URL.Port() != "80" && req.URL.Port() != "443") {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	req, err := http.NewRequest("GET", "http://"+domain+"/", nil)
	if err != nil {
		return 0, "", "", err
	}
	req.Header.Set("User-Agent", agent)
	req.Header.Set("Accept", "text/html")
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return resp.StatusCode, resp.Header.Get("Location"), strings.ToLower(string(body)), nil
}

// cloakCompare finds what only the crawler got.
func cloakCompare(domain string, bStatus int, bLoc, bBody string, gStatus int, gLoc, gBody string) (severity, detail string) {
	for _, word := range cloakWords {
		if strings.Contains(gBody, word) && !strings.Contains(bBody, word) {
			return "critical", "only Googlebot sees the word \"" + word + "\""
		}
	}
	if gLoc != "" && gLoc != bLoc {
		if u, err := url.Parse(gLoc); err == nil && u.Host != "" && strings.TrimPrefix(u.Hostname(), "www.") != strings.TrimPrefix(domain, "www.") {
			return "critical", "only Googlebot is redirected, to " + cleanText(u.Host, 200)
		}
	}
	if gStatus != bStatus && gStatus < 400 && bStatus < 400 {
		return "warning", "Googlebot and a browser get different answers"
	}
	return "", ""
}

// detectCloak is the detect.cloak operation. Payload: domains.
func detectCloak(payload map[string]any) (map[string]any, error) {
	findings := []map[string]string{}
	errs := map[string]string{}
	for _, domain := range anyStrings(payload["domains"]) {
		domain = strings.ToLower(domain)
		if !domainRE.MatchString(domain) || len(findings)+len(errs) >= 500 {
			continue
		}
		bs, bl, bb, err := cloakFetch(domain, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36")
		if err == nil {
			var gs int
			var gl, gb string
			if gs, gl, gb, err = cloakFetch(domain, "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"); err == nil {
				if sev, detail := cloakCompare(domain, bs, bl, bb, gs, gl, gb); sev != "" {
					findings = append(findings, map[string]string{"domain": domain, "severity": sev, "detail": detail})
				}
				continue
			}
		}
		errs[domain] = cleanText(err.Error(), 200)
	}
	return map[string]any{"findings": findings, "errors": errs}, nil
}

// Other ACME certificate authorities: the check of their address, and how certbot gets their
// external account binding (EAB).

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

var eabRE = regexp.MustCompile(`^[A-Za-z0-9_=+/-]{1,500}$`)

// acmeCheck: the panel asks before it saves an authority.
func acmeCheck(payload map[string]any) (map[string]any, error) {
	if err := checkACMEDirectory(str(payload, "server")); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true}, nil
}

// acmeURL parses an address certbot will call: https on the standard port, without credentials.
func acmeURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 500 || u.Scheme != "https" || u.User != nil || u.Fragment != "" ||
		!domainRE.MatchString(strings.ToLower(u.Hostname())) || (u.Port() != "" && u.Port() != "443") || strings.ContainsAny(raw, " \t\r\n\"'\\") {
		return nil, errors.New("the ACME directory must be an https:// address with a host name, on port 443")
	}
	return u, nil
}

// checkACMEDirectory fetches the directory and checks that it is one. Root's certbot later calls
// this address and the ones the directory names, so none may be inside the server or its network.
// shortcut: certbot looks the names up again, so an authority that changes its DNS between the
// check and the call is not caught; run certbot behind a filtering proxy if that matters.
func checkACMEDirectory(server string) error {
	u, err := acmeURL(server)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("the address redirects") },
		Transport:     &http.Transport{DialContext: guardedDialer(8*time.Second, "443").DialContext, Proxy: nil, TLSHandshakeTimeout: 8 * time.Second, DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("the ACME directory does not answer: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("the ACME directory answers HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return err
	}
	endpoints, err := acmeEndpoints(raw)
	if err != nil {
		return err
	}
	for host := range endpoints {
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return fmt.Errorf("the ACME directory names %s: %w", host, err)
		}
		for _, a := range addrs {
			if !publicAddr(a) {
				return fmt.Errorf("the ACME directory names %s, which is not a public address", host)
			}
		}
	}
	return nil
}

// acmeEndpoints are the hosts an ACME directory (RFC 8555, 7.1.1) sends its clients to.
func acmeEndpoints(raw []byte) (map[string]bool, error) {
	var directory map[string]any
	if json.Unmarshal(raw, &directory) != nil {
		return nil, errors.New("this address is not an ACME directory")
	}
	hosts := map[string]bool{}
	for _, name := range []string{"newNonce", "newAccount", "newOrder", "revokeCert", "keyChange", "renewalInfo"} {
		value, present := directory[name]
		if !present && (name == "keyChange" || name == "revokeCert" || name == "renewalInfo") {
			continue
		}
		address, _ := value.(string)
		u, err := acmeURL(address)
		if err != nil {
			return nil, fmt.Errorf("this address is not a usable ACME directory (%s)", name)
		}
		hosts[strings.ToLower(u.Hostname())] = true
	}
	return hosts, nil
}

// eabConfig writes the external account binding to a private certbot config file: on the command
// line any user could read it in /proc. The caller removes the file with the returned function.
func eabConfig(kid, hmac string) (args []string, remove func(), err error) {
	remove = func() {}
	// Half a pair was ignored before authorities had their own table: one saved then must keep working.
	if kid == "" || hmac == "" {
		return nil, remove, nil
	}
	if !eabRE.MatchString(kid) || !eabRE.MatchString(hmac) {
		return nil, remove, errors.New("its EAB key ID or HMAC key has characters that are not allowed, enter them again")
	}
	f, err := os.CreateTemp("", "otono-eab-*.ini") // 0600
	if err != nil {
		return nil, remove, err
	}
	remove = func() { _ = os.Remove(f.Name()) }
	_, err = fmt.Fprintf(f, "eab-kid = %s\neab-hmac-key = %s\n", kid, hmac)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		remove()
		return nil, func() {}, err
	}
	return []string{"--config", f.Name()}, remove, nil
}

var lineageServerRE = regexp.MustCompile(`(?m)^server\s*=\s*(\S+)\s*$`)

// sameACMEServer reports whether the certificate certbot keeps came from server ("" is Let's
// Encrypt). renewal is the content of its file in /etc/letsencrypt/renewal.
func sameACMEServer(renewal, server string) bool {
	from := ""
	if m := lineageServerRE.FindStringSubmatch(renewal); m != nil {
		from = m[1]
	}
	if server == "" {
		return from == "" || strings.HasSuffix(strings.TrimSuffix(strings.TrimPrefix(from, "https://"), "/directory"), ".api.letsencrypt.org")
	}
	return from == server
}

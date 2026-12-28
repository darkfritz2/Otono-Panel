package main

// Many accounts at once from a cPanel server: the WHM API (port 2087) with the password or an API
// token of root or a reseller lists them, and gives each transfer a cPanel token of its own account for a day. The
// transfer is then the same as for one account (migration_transfer.go).

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var whmUserRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

type whmClient struct {
	base, auth string
	http       *http.Client
}

func newWHMClient(payload map[string]any) (*whmClient, error) {
	host, port, username, token := str(payload, "host"), str(payload, "whmPort"), str(payload, "whmUser"), str(payload, "token")
	if port == "" {
		port = "2087"
	}
	if !transferHostRE.MatchString(host) || !transferPortRE.MatchString(port) || !whmUserRE.MatchString(username) {
		return nil, errors.New("host, port or WHM user is not valid")
	}
	password := str(payload, "password")
	if (token == "" && password == "") || strings.ContainsAny(token+password, "\r\n") {
		return nil, errors.New("the WHM password or an API token is required")
	}
	auth := "whm " + username + ":" + token
	if token == "" {
		auth = "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
	}
	tlsConfig, err := transferTLS(payload)
	if err != nil {
		return nil, err
	}
	return &whmClient{base: "https://" + host + ":" + port, auth: auth, http: &http.Client{
		Timeout:       2 * time.Minute,
		Transport:     &http.Transport{TLSClientConfig: tlsConfig},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// call runs one WHM API 1 function and decodes its data into out.
func (c *whmClient) call(function string, args url.Values, out any) error {
	args.Set("api.version", "1")
	req, err := http.NewRequest("GET", c.base+"/json-api/"+function+"?"+args.Encode(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.auth)
	resp, err := c.http.Do(req)
	if err != nil {
		return transferTLSError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return errors.New("the WHM server refused the login (check the user and the password or API token; a password does not work for a user with two-factor authentication, and a token needs the list-accts and cpanel-api privileges)")
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("WHM API %s: HTTP %d", function, resp.StatusCode)
	}
	var envelope struct {
		Metadata struct {
			Result json.Number `json:"result"`
			Reason string      `json:"reason"`
		} `json:"metadata"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&envelope); err != nil {
		return fmt.Errorf("WHM API %s: %v", function, err)
	}
	if envelope.Metadata.Result.String() != "1" {
		return fmt.Errorf("WHM API %s: %s", function, envelope.Metadata.Reason)
	}
	return json.Unmarshal(envelope.Data, out)
}

// uapi runs a cPanel function as one of the server's accounts.
func (c *whmClient) uapi(account, module, function string, args url.Values, out any) error {
	args.Set("cpanel.user", account)
	args.Set("cpanel.module", module)
	args.Set("cpanel.function", function)
	var data struct {
		UAPI struct {
			Status json.Number     `json:"status"`
			Errors []string        `json:"errors"`
			Data   json.RawMessage `json:"data"`
		} `json:"uapi"`
	}
	if err := c.call("uapi_cpanel", args, &data); err != nil {
		return err
	}
	if data.UAPI.Status.String() != "1" {
		return fmt.Errorf("cPanel API %s::%s for %s: %s", module, function, account, strings.Join(data.UAPI.Errors, "; "))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data.UAPI.Data, out)
}

// accountToken makes a cPanel API token for one account; revoke removes it again.
func (c *whmClient) accountToken(account, id string) (token string, revoke func(), err error) {
	name := "otono-transfer-" + id
	var made struct {
		Token string `json:"token"`
	}
	// Left over from a run that was cut off: a token of that name would refuse the new one.
	drop := func() { _ = c.uapi(account, "Tokens", "revoke", url.Values{"name": {name}}, nil) }
	drop()
	expires := strconv.FormatInt(time.Now().Add(24*time.Hour).Unix(), 10)
	if err := c.uapi(account, "Tokens", "create_full_access", url.Values{"name": {name}, "expires_at": {expires}}, &made); err != nil {
		return "", nil, err
	}
	if made.Token == "" {
		return "", nil, errors.New("the cPanel server returned no token for " + account)
	}
	return made.Token, drop, nil
}

// migrationAccounts lists the accounts of a WHM server.
func migrationAccounts(payload map[string]any) (map[string]any, error) {
	c, err := newWHMClient(payload)
	if err != nil {
		return nil, err
	}
	var data struct {
		Accounts []struct {
			User      string      `json:"user"`
			Domain    string      `json:"domain"`
			Plan      string      `json:"plan"`
			Owner     string      `json:"owner"`
			DiskUsed  string      `json:"diskused"`
			Suspended json.Number `json:"suspended"`
		} `json:"acct"`
	}
	if err := c.call("listaccts", url.Values{"want": {"user,domain,plan,owner,diskused,suspended"}}, &data); err != nil {
		return nil, err
	}
	items := []map[string]any{}
	for _, a := range data.Accounts {
		if cpmoveRootRE.MatchString("cpmove-" + a.User) { // it goes into file names and URLs
			items = append(items, map[string]any{"user": a.User, "domain": a.Domain, "plan": a.Plan, "owner": a.Owner, "diskUsed": a.DiskUsed, "suspended": a.Suspended.String() == "1"})
		}
	}
	out := map[string]any{"items": items}
	// A direct copy will sign in over SSH as root: the page shows the keys' fingerprints first, and
	// the transfer is held to the one the administrator confirmed (migration_direct.go).
	if insecure, _ := payload["insecure"].(bool); !insecure && str(payload, "whmUser") == "root" && str(payload, "password") != "" && str(payload, "token") == "" {
		port := str(payload, "sshPort")
		if port == "" {
			port = "22"
		}
		keys, err := sshHostKeys(str(payload, "host"), port)
		if err != nil {
			out["sshError"] = err.Error()
		}
		list := []map[string]any{}
		for _, key := range keys {
			list = append(list, map[string]any{"type": key.Type, "sha256": key.SHA256})
		}
		out["sshKeys"] = list
	}
	return out, nil
}

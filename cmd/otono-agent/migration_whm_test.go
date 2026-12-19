package main

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestWHMListAndToken(t *testing.T) {
	var calls []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, pass, _ := r.BasicAuth(); r.Header.Get("Authorization") != "whm root:SECRET" && (user != "root" || pass != "PA:SS") {
			w.WriteHeader(403)
			return
		}
		q := r.URL.Query()
		calls = append(calls, r.URL.Path+" "+q.Get("cpanel.user")+" "+q.Get("cpanel.function"))
		switch {
		case r.URL.Path == "/json-api/listaccts":
			fmt.Fprint(w, `{"metadata":{"result":1},"data":{"acct":[{"user":"shop","domain":"shop.test","plan":"p","owner":"root","diskused":"14M","suspended":0},{"user":"../x","domain":"x.test","suspended":1}]}}`)
		case q.Get("cpanel.function") == "create_full_access":
			fmt.Fprint(w, `{"metadata":{"result":1},"data":{"uapi":{"status":1,"errors":null,"data":{"token":"T1","create_time":1}}}}`)
		default:
			fmt.Fprint(w, `{"metadata":{"result":1},"data":{"uapi":{"status":1,"errors":null,"data":1}}}`)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	payload := map[string]any{"host": u.Hostname(), "whmPort": u.Port(), "whmUser": "root", "token": "SECRET", "certSha256": fmt.Sprintf("%x", sha256.Sum256(srv.Certificate().Raw))}
	list, err := migrationAccounts(payload)
	if err != nil {
		t.Fatal(err)
	}
	items := list["items"].([]map[string]any)
	if len(items) != 1 || items[0]["user"] != "shop" || items[0]["suspended"] != false {
		t.Errorf("accounts: %v", items)
	}
	c, err := newWHMClient(payload)
	if err != nil {
		t.Fatal(err)
	}
	token, revoke, err := c.accountToken("shop", "7")
	if err != nil || token != "T1" {
		t.Fatalf("token %q, %v", token, err)
	}
	revoke()
	if got := strings.Join(calls, "|"); !strings.HasSuffix(got, "shop revoke|/json-api/uapi_cpanel shop create_full_access|/json-api/uapi_cpanel shop revoke") {
		t.Errorf("calls: %s", got)
	}
	delete(payload, "token")
	payload["password"] = "PA:SS"
	if list, err := migrationAccounts(payload); err != nil || len(list["items"].([]map[string]any)) != 1 {
		t.Errorf("with the password: %v, %v", list, err)
	}
	delete(payload, "password")
	if _, err := migrationAccounts(payload); err == nil {
		t.Error("no password and no token must fail")
	}
	payload["token"] = "wrong"
	if _, err := migrationAccounts(payload); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("wrong token: %v", err)
	}
	payload["token"] = "SECRET"
	delete(payload, "certSha256")
	if _, err := migrationAccounts(payload); err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Errorf("an untrusted certificate must fail: %v", err)
	}
	payload["insecure"] = true
	if _, err := migrationAccounts(payload); err != nil {
		t.Errorf("accepted untrusted certificate: %v", err)
	}
	payload["certSha256"] = strings.Repeat("0", 64) // a fingerprint is checked all the same
	if _, err := migrationAccounts(payload); err == nil {
		t.Error("a wrong fingerprint must fail")
	}
}

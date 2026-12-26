package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestAppNginxKeepsCertificateCheck(t *testing.T) {
	out := appNginx("server {\n    location / {\n        proxy_pass http://127.0.0.1:8008;\n    }\n    location ~ /\\.(?!well-known) { deny all; }\n}\n", 31001)
	for _, want := range []string{"proxy_pass http://127.0.0.1:31001;", "location ^~ /.well-known/acme-challenge/ {\n        location ~ \"" + phpSourceFiles(false) + "\" { deny all; }\n", "        proxy_pass http://127.0.0.1:8008;", "location ~ /\\.(?!well-known)"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Count(out, "location / {") != 1 {
		t.Errorf("location / must occur once:\n%s", out)
	}
}

func TestAppOLSVhost(t *testing.T) {
	conf := olsVhostConf(olsSite{Domain: "app.test", User: "nobody", Root: "/home/x/public_html", Safe: "app_test", AppPort: 31001}, nil)
	for _, want := range []string{"autoLoadHtaccess        0", "RewriteRule .* - [E=OTONO_APP_PORT:31001]\nEND_rules", "address                 " + appGateAddr, "extprocessor otono-app-31001 {", "handler                 otono-app-31001\n", "websocket / {\n  address                 127.77.121.25:1010\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "127.0.0.1:31001") {
		t.Errorf("the app can be reached around the gateway:\n%s", conf)
	}
	if strings.Contains(conf, olsAccessBegin) || strings.Contains(conf, "lsapi") {
		t.Errorf("an app site has no .htaccess or PHP blocks:\n%s", conf)
	}
}

func freeAppPort(t *testing.T) (net.Listener, string) {
	for port := appPortMax; port > appPortMax-200; port-- {
		if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			return l, strconv.Itoa(port)
		}
	}
	t.Skip("no free app port")
	return nil, ""
}

func TestAppGate(t *testing.T) {
	// The test app listens in the app port range, as the gateway goes nowhere else.
	app := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Host, " ", r.RequestURI, " ", r.Header.Get("X-Forwarded-For"), " ", r.Header.Get("X-Forwarded-Proto"))
	}))
	listener, port := freeAppPort(t)
	app.Listener.Close()
	app.Listener = listener
	app.Start()
	defer app.Close()
	get := func(env string) (int, string) {
		r := httptest.NewRequest("GET", "http://shop.test/", nil)
		r.RequestURI = "/a%2Fb?x=1"
		r.RemoteAddr = "203.0.113.5:1234"
		r.Header.Set("X-Forwarded-For", "10.0.0.1")
		w := httptest.NewRecorder()
		appGateHandler(func(*http.Request) map[string]string { return map[string]string{"OTONO_APP_PORT": env} }).ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if code, body := get(port); code != 200 || body != "shop.test /a%2Fb?x=1 203.0.113.5 http" {
		t.Errorf("got %d %q", code, body)
	}
	for _, bad := range []string{"", "22", "7443", "33000", "30000@evil.test", "30000/x"} {
		if code, _ := get(bad); code != 404 {
			t.Errorf("port %q: %d, want 404", bad, code)
		}
	}
}

// NGINX with Apache behind it: no way to the app that ModSecurity does not see.
func TestAppNginxApache(t *testing.T) {
	out := appNginxApache(nginxApacheSite("80", "app.test", ""), 31001)
	check, socket, found := strings.Cut(out, "location @otono_websocket {")
	if !found || strings.Contains(check, "31001") || !strings.HasPrefix(strings.TrimSpace(socket), "auth_request /otono-websocket-check;") {
		t.Errorf("the app can be reached around Apache:\n%s", out)
	}
	for _, want := range []string{"        internal;\n        proxy_pass http://127.0.0.1:8008$request_uri;", "location / {\n        set $otono_app", "location ~ /\\.(?!well-known) { deny all; }"} {
		if strings.Count(out, want) != 1 {
			t.Errorf("%q must occur once in\n%s", want, out)
		}
	}
	w, r := httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil)
	r.Header.Set(appGateCheck, "1")
	appGateHandler(func(*http.Request) map[string]string { return map[string]string{"OTONO_APP_PORT": "31001"} }).ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Errorf("the check of a WebSocket: %d", w.Code)
	}
}

// A WebSocket on OpenLiteSpeed: the app gets it only after the web server let the same request through.
func TestAppSocket(t *testing.T) {
	reached := 0
	app := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached++
		fmt.Fprint(w, r.Host, " ", r.RequestURI, " ", r.Header["X-Forwarded-For"], " ", r.Header.Get("X-Real-IP"), " ", r.Header.Get("X-Forwarded-Proto"), " ", r.Header.Get("Upgrade"))
	}))
	listener, port := freeAppPort(t)
	app.Listener.Close()
	app.Listener = listener
	app.Start()
	defer app.Close()

	// OpenLiteSpeed's part: a refused address, and the site's app as the vhost names it.
	site := port
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "shop.test" || r.Header.Get("Upgrade") != "" || strings.Contains(r.RequestURI, "attack") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		appGateHandler(func(*http.Request) map[string]string { return map[string]string{"OTONO_APP_PORT": site} }).ServeHTTP(w, r)
	}))
	defer front.Close()

	number, _ := strconv.Atoi(port)
	host, _, _ := net.SplitHostPort(appSocketAddr(number))
	socket, err := net.Listen("tcp4", host+":0")
	if err != nil {
		t.Skip(err)
	}
	gate := httptest.NewUnstartedServer(appSocketHandler(front.Listener.Addr().String()))
	gate.Listener.Close()
	gate.Listener = socket
	gate.Start()
	defer gate.Close()

	ask := func(method, path, body string, change func(http.Header)) (int, string) {
		r, _ := http.NewRequest(method, gate.URL+path, strings.NewReader(body))
		r.Host = "shop.test"
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", "websocket")
		r.Header["X-Forwarded-For"] = []string{"10.0.0.1", "203.0.113.5"}
		r.Header["X-Forwarded-Proto"] = []string{"gopher", "https"}
		r.Header.Set("X-Real-IP", "10.0.0.1")
		if change != nil {
			change(r.Header)
		}
		answer, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer answer.Body.Close()
		text, _ := io.ReadAll(answer.Body)
		return answer.StatusCode, string(text)
	}
	if code, body := ask("GET", "/a%2Fb?x=1;y", "", nil); code != 200 || body != "shop.test /a%2Fb?x=1;y [203.0.113.5] 203.0.113.5 https websocket" {
		t.Errorf("got %d %q", code, body)
	}
	reached = 0
	for name, got := range map[string]func() (int, string){
		"attack":     func() (int, string) { return ask("GET", "/attack", "", nil) },
		"post":       func() (int, string) { return ask("POST", "/", "x=1", nil) },
		"body":       func() (int, string) { return ask("GET", "/", "x=1", nil) },
		"no upgrade": func() (int, string) { return ask("GET", "/", "", func(h http.Header) { h.Del("Upgrade") }) },
		"no address": func() (int, string) { return ask("GET", "/", "", func(h http.Header) { h.Del("X-Forwarded-For") }) },
		"bad address": func() (int, string) {
			return ask("GET", "/", "", func(h http.Header) { h.Set("X-Forwarded-For", "x") })
		},
		"other site": func() (int, string) { site = "30001"; return ask("GET", "/", "", nil) },
	} {
		if code, body := got(); code < 400 || code > 499 || reached != 0 {
			t.Errorf("%s: %d %q, reached the app %d times", name, code, body, reached)
		}
		site = port
	}
}

package main

// A Node.js, Python or Ruby app on one of its account's domains: the site sends every request to
// the app's port on 127.0.0.1, except Let's Encrypt's check, which stays in the document root.
// NGINX proxies to the app itself for a site without Apache. Apache's HTTP proxy modules are unloaded
// (docs/WEB_SERVER.md: an .htaccess could use them), so Apache hands the request over FastCGI to a
// small gateway, this binary as "otono-agent app-gate", which runs as its own unprivileged user.
// OpenLiteSpeed uses it too: its own proxy passes on the X-Forwarded-For a visitor made up, and
// ModSecurity does not see its WebSocket requests.
//
// shortcut: a stopped app leaves its port free, and any local user can listen on it; give every
// app a Unix socket in a folder of its own if accounts on one server cannot be trusted that far.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/fcgi"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// Below 1024, so no account can take the port while the gateway is down.
	appGateAddr = "127.0.0.1:1009"
	// OpenLiteSpeed's WebSocket requests, on every address of the loopback card: appSocketAddr.
	appSocketPort = 1010
	appGateUnit   = "otono-appgate" // does not match otono-app-*, the units of the apps
	acmePrefix    = "/.well-known/acme-challenge/"
)

// siteAppPort is the port of the app that serves the site, 0 for none. An app whose unit is not
// the account's own (not deployed yet, removed) is ignored: the site shows its files.
func siteAppPort(payload map[string]any, username string) int {
	port := intValue(payload, "appPort", 0)
	if port < appPortMin || port > appPortMax {
		return 0
	}
	for _, unit := range accountAppUnits(username) {
		if raw, err := os.ReadFile("/etc/systemd/system/" + unit + ".service"); err == nil {
			if m := appPortRE.FindStringSubmatch(string(raw)); m != nil && m[1] == strconv.Itoa(port) {
				return port
			}
		}
	}
	return 0
}

// appNginx sends a site's NGINX config to the app; what "/" did stays for the certificate check.
func appNginx(config string, port int) string {
	app := fmt.Sprintf(`    location / {
        proxy_pass http://127.0.0.1:%d;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $http_connection;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        proxy_buffering off;
        proxy_read_timeout 300s;
    }
`, port)
	return strings.Replace(config, "    location / {", app+"    location ^~ "+acmePrefix+" {\n        location ~ \""+phpSourceFiles(false)+"\" { deny all; }\n       ", 1)
}

// appNginxApache is for a site of the NGINX and Apache web stack: requests go through Apache and its
// gateway, so ModSecurity checks them. A WebSocket cannot (the gateway speaks FastCGI): NGINX connects it
// to the app after Apache has checked its opening request, which the gateway answers with a 204.
func appNginxApache(config string, port int) string {
	config = strings.Replace(config, "    location / {\n", `    location / {
        set $otono_app "$request_method $http_upgrade";
        if ($otono_app ~* "^GET websocket$") { return 418; }
        error_page 418 = @otono_websocket;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_read_timeout 300s;
`, 1)
	return strings.Replace(config, "    location ~ /\\.(?!well-known)", fmt.Sprintf(`    location = /otono-websocket-check {
        internal;
        proxy_pass http://127.0.0.1:8008$request_uri;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header %s 1;
    }
    location @otono_websocket {
        auth_request /otono-websocket-check;
        proxy_pass http://127.0.0.1:%d;
        proxy_pass_request_body off;
        proxy_http_version 1.1;
        proxy_set_header Content-Length "";
        proxy_set_header Upgrade websocket;
        proxy_set_header Connection upgrade;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        proxy_read_timeout 300s;
    }
    location ~ /\.(?!well-known)`, appGateCheck, port), 1)
}

// appGateCheck marks a request that only asks whether ModSecurity lets it through. A visitor who
// sends it gets the empty answer.
const appGateCheck = "X-Otono-Check"

// appApache are the lines of an Apache site that sends everything to the gateway. ProxyPass at
// this level answers before any folder or .htaccess is looked at. The distribution's welcome.conf sends a 403
// on "/" to /.noindex.html, which would reach the app with the address ModSecurity has just refused.
func appApache(port int) string {
	return fmt.Sprintf(`    AllowEncodedSlashes NoDecode
    ProxyPass "%s" "!"
    ProxyPass "/" "fcgi://%s/" timeout=300 flushpackets=on
    <Location "/">
        CGIPassAuth On
        ErrorDocument 403 default
    </Location>
    ProxyFCGISetEnvIf "true" OTONO_APP_PORT %d
%s`, acmePrefix, appGateAddr, port, phpSourceApache("    ", false)) // for the folder that is not sent on
}

// appSocketAddr is where OpenLiteSpeed sends the WebSocket requests of an app. It cannot add the port
// to such a request, so the address says it.
func appSocketAddr(port int) string {
	return fmt.Sprintf("127.77.%d.%d:%d", port>>8, port&255, appSocketPort)
}

// appOLSRule names the app to the gateway: a rule of the vhost, which a visitor's header cannot replace.
func appOLSRule(port int) string {
	return fmt.Sprintf("RewriteRule .* - [E=OTONO_APP_PORT:%d]\n", port)
}

// appOLS are the blocks of an OpenLiteSpeed site served by the app. Each app has a backend of its own name:
// OpenLiteSpeed joins those of the same name across sites, and maxConns might then count for all apps together.
func appOLS(port int) string {
	return fmt.Sprintf(`extprocessor otono-app-%[4]d {
  type                    fcgi
  address                 %[1]s
  maxConns                100
  initTimeout             60
  retryTimeout            0
  persistConn             0
  respBuffer              0
  autoStart               0
}

context %[2]s {
  location                $DOC_ROOT%[2]s
  allowBrowse             1
}

context / {
  type                    fcgi
  handler                 otono-app-%[4]d
  addDefaultCharset       off
}

websocket / {
  address                 %[3]s
}
`, appGateAddr, acmePrefix, appSocketAddr(port), port)
}

// ensureAppGate installs and starts the gateway.
func ensureAppGate() error {
	path := "/etc/systemd/system/" + appGateUnit + ".service"
	unit := `[Unit]
Description=Otono Panel gateway from the web server to the apps of accounts
After=network.target
[Service]
DynamicUser=yes
ExecStart=/usr/local/bin/otono-agent app-gate
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectSystem=strict
RestrictAddressFamilies=AF_INET AF_UNIX
Restart=always
RestartSec=1
[Install]
WantedBy=multi-user.target
`
	if old, err := os.ReadFile(path); err != nil || string(old) != unit {
		if err := writeFileSynced(path, []byte(unit), 0644); err != nil {
			return err
		}
		if out, err := runFor(30*time.Second, "systemctl", "daemon-reload"); err != nil {
			return errors.New(lastLines(out, 2))
		}
	}
	if out, err := runFor(60*time.Second, "systemctl", "enable", "--now", appGateUnit); err != nil {
		return fmt.Errorf("app gateway: %s", lastLines(out, 2))
	}
	return nil
}

var appGatePortRE = regexp.MustCompile(`^3[0-9]{4}$`)

// appGateProxy passes a request on to the port that the web server named.
func appGateProxy(port func(*http.Request) string) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		FlushInterval: -1,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(&url.URL{Scheme: "http", Host: "127.0.0.1:" + port(r.In)})
			r.Out.URL.RawQuery = r.In.URL.RawQuery // as sent: Go leaves out what it cannot read
			r.Out.Host = r.In.Host
			r.SetXForwarded() // replaces what the client sent
			if host, _, err := net.SplitHostPort(r.In.RemoteAddr); err == nil {
				r.Out.Header.Set("X-Real-IP", host)
			}
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "The application does not answer.", http.StatusBadGateway)
		},
	}
}

// appGateHandler takes the requests that come over FastCGI. What a client sends arrives as HTTP_*, and
// the vhost removes a value that an .htaccess set.
func appGateHandler(env func(*http.Request) map[string]string) http.Handler {
	proxy := appGateProxy(func(r *http.Request) string { return env(r)["OTONO_APP_PORT"] })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := env(r)["OTONO_APP_PORT"]
		port, _ := strconv.Atoi(name)
		if !appGatePortRE.MatchString(name) || port < appPortMin || port > appPortMax {
			http.Error(w, "Not found", http.StatusNotFound)
			return
		}
		if check := r.Header.Get(appGateCheck); check != "" {
			if check != "1" && check != name { // appSocketHandler asks about its own app
				http.Error(w, "Another site", http.StatusMisdirectedRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// RequestURI as the client sent it: the URL rebuilt from CGI variables may be decoded.
		if u, err := url.ParseRequestURI(r.RequestURI); err == nil {
			r.URL = u
		}
		proxy.ServeHTTP(w, r)
	})
}

// appSocketHandler takes the WebSocket requests of OpenLiteSpeed, which hands them over before its
// ModSecurity has seen them. So the same request goes back to OpenLiteSpeed (front) first, without the wish for a
// WebSocket: only when it comes through to appGateHandler (204) is the visitor connected to the app.
func appSocketHandler(front string) http.Handler {
	port := func(r *http.Request) string {
		if local, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr); ok {
			if ip := local.IP.To4(); ip != nil && ip[0] == 127 && ip[1] == 77 {
				if port := int(ip[2])<<8 | int(ip[3]); port >= appPortMin && port <= appPortMax {
					return strconv.Itoa(port)
				}
			}
		}
		return ""
	}
	proxy := appGateProxy(port)
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", front)
			},
			DisableCompression: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := port(r)
		if name == "" {
			http.Error(w, "Not found", http.StatusNotFound)
			return
		}
		// OpenLiteSpeed adds the address it sees as the last line, after what the visitor sent.
		var visitor net.IP
		if list := r.Header.Values("X-Forwarded-For"); len(list) > 0 {
			visitor = net.ParseIP(strings.TrimSpace(list[len(list)-1]))
		}
		if visitor == nil || r.Method != http.MethodGet || r.ContentLength != 0 || !strings.HasPrefix(r.RequestURI, "/") ||
			!strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "Bad request", http.StatusBadRequest)
			return
		}
		// shortcut: over plain HTTP a visitor can claim HTTPS for a WebSocket, because OpenLiteSpeed adds this
		// line for HTTPS only; compare the order of the raw lines if an app ever decides by it.
		if list := r.Header.Values("X-Forwarded-Proto"); len(list) > 0 && list[len(list)-1] == "https" {
			r.TLS = &tls.ConnectionState{}
		}
		r.RemoteAddr = net.JoinHostPort(visitor.String(), "0")

		check := &http.Request{Method: http.MethodGet, URL: &url.URL{Scheme: "http", Host: r.Host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}, Host: r.Host, Header: r.Header.Clone()}
		check.Header.Del("Upgrade")
		check.Header.Del("Connection")
		check.Header.Set(appGateCheck, name)
		if r.UserAgent() == "" {
			check.Header.Set("User-Agent", "") // or Go adds its own
		}
		answer, err := client.Do(check.WithContext(r.Context()))
		if err != nil {
			http.Error(w, "The web server does not answer.", http.StatusBadGateway)
			return
		}
		answer.Body.Close()
		if answer.StatusCode != http.StatusNoContent {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		proxy.ServeHTTP(w, r)
	})
}

// appGateServe is the gateway itself.
func appGateServe() {
	go func() {
		// Bound to the loopback card: every 127.77.x.y, and nothing from outside.
		config := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
			var err error
			if ctl := c.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), "lo") }); ctl != nil {
				return ctl
			}
			return err
		}}
		listener, err := config.Listen(context.Background(), "tcp4", fmt.Sprintf("0.0.0.0:%d", appSocketPort))
		if err != nil {
			log.Printf("WebSockets of apps: %v", err) // the other requests go on
			return
		}
		server := &http.Server{Handler: appSocketHandler("127.0.0.1:80"), ReadHeaderTimeout: 30 * time.Second}
		// One request per connection: OpenLiteSpeed adds the visitor's address to the first one only.
		server.SetKeepAlivesEnabled(false)
		log.Print(server.Serve(listener))
	}()
	listener, err := net.Listen("tcp4", appGateAddr)
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(fcgi.Serve(listener, appGateHandler(fcgi.ProcessEnv)))
}

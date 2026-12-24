package main

// A Node.js, Python or Ruby app on one of its account's domains: the site sends every request to
// the app's port on 127.0.0.1, except Let's Encrypt's check, which stays in the document root.
// NGINX and OpenLiteSpeed proxy to the app themselves. Apache's HTTP proxy modules are unloaded
// (docs/WEB_SERVER.md: an .htaccess could use them), so Apache hands the request over FastCGI to a
// small gateway, this binary as "otono-agent app-gate", which runs as its own unprivileged user.
//
// shortcut: a stopped app leaves its port free, and any local user can listen on it; give every
// app a Unix socket in a folder of its own if accounts on one server cannot be trusted that far.

import (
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
	"time"
)

const (
	// Below 1024, so no account can take the port while the gateway is down.
	appGateAddr = "127.0.0.1:1009"
	appGateUnit = "otono-appgate" // does not match otono-app-*, the units of the apps
	acmePrefix  = "/.well-known/acme-challenge/"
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

// appApache are the lines of an Apache site that sends everything to the gateway. ProxyPass at
// this level answers before any folder or .htaccess is looked at.
func appApache(port int) string {
	return fmt.Sprintf(`    AllowEncodedSlashes NoDecode
    ProxyPass "%s" "!"
    ProxyPass "/" "fcgi://%s/" timeout=300 flushpackets=on
    <Location "/">
        CGIPassAuth On
    </Location>
    ProxyFCGISetEnvIf "true" OTONO_APP_PORT %d
%s`, acmePrefix, appGateAddr, port, phpSourceApache("    ", false)) // for the folder that is not sent on
}

// appOLS are the blocks of an OpenLiteSpeed site served by the app.
func appOLS(port int) string {
	return fmt.Sprintf(`extprocessor otono-app {
  type                    proxy
  address                 127.0.0.1:%[1]d
  maxConns                100
  initTimeout             60
  retryTimeout            0
  respBuffer              0
}

context %[2]s {
  location                $DOC_ROOT%[2]s
  allowBrowse             1
}

context / {
  type                    proxy
  handler                 otono-app
  addDefaultCharset       off
}

websocket / {
  address                 127.0.0.1:%[1]d
}
`, port, acmePrefix)
}

// ensureAppGate installs and starts the gateway.
func ensureAppGate() error {
	path := "/etc/systemd/system/" + appGateUnit + ".service"
	unit := `[Unit]
Description=Otono Panel gateway from Apache to the apps of accounts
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

// appGateHandler passes a request on to the port the vhost names: what a client sends arrives as
// HTTP_*, and the vhost removes a value that an .htaccess set.
func appGateHandler(env func(*http.Request) map[string]string) http.Handler {
	proxy := &httputil.ReverseProxy{
		FlushInterval: -1,
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(&url.URL{Scheme: "http", Host: "127.0.0.1:" + env(r.In)["OTONO_APP_PORT"]})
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
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := env(r)["OTONO_APP_PORT"]
		port, _ := strconv.Atoi(name)
		if !appGatePortRE.MatchString(name) || port < appPortMin || port > appPortMax {
			http.Error(w, "Not found", http.StatusNotFound)
			return
		}
		// RequestURI as the client sent it: the URL rebuilt from CGI variables may be decoded.
		if u, err := url.ParseRequestURI(r.RequestURI); err == nil {
			r.URL = u
		}
		proxy.ServeHTTP(w, r)
	})
}

// appGateServe is the gateway itself.
func appGateServe() {
	listener, err := net.Listen("tcp4", appGateAddr)
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(fcgi.Serve(listener, appGateHandler(fcgi.ProcessEnv)))
}

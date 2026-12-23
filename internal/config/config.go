// Package config reads otonod's settings from the environment. The systemd unit
// loads them from /etc/otono/v3.env. That file holds the database password, so it
// must stay readable only by root and the otono group.
package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the start-up configuration. AdminPassword is used once, to create the
// first administrator in an empty database.
type Config struct {
	Addr            string
	UserAddr        string
	LSAdminAddr     string
	DSN             string
	PublicURL       string
	CookieSecure    bool
	TLS             bool   // HTTPS on the panel ports (default on)
	TLSCert         string // certificate the administrator installed; empty: self-signed
	TLSKey          string
	SessionDuration time.Duration
	AdminPassword   string
	AdminEmail      string
	PanelOnly       bool   // install.sh --panel-only: no mailboxes, DNS or FTP on this server
	DNSServers      string // install.sh --dns-servers: addresses of the servers that will answer DNS
	AccountServers  string // install.sh --account-servers: addresses of the servers that will hold accounts
	OpenDNS         bool   // install.sh --dns=local: the servers that hold accounts answer DNS on port 53
	Setup           bool   // install.sh without a choice: the setup wizard asks at the first sign-in
	Company         string
	GeoIPPath       string
}

// env returns the trimmed variable, or fallback when it is unset or blank.
func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// Load never fails: a missing or bad value falls back to its default. An empty DSN
// is refused later by store.Open.
func Load() Config {
	dsn := env("OTONO_DB_DSN", "")
	hours, _ := strconv.Atoi(env("OTONO_SESSION_HOURS", "12"))
	if hours < 1 {
		hours = 12
	}
	tlsOn := env("OTONO_TLS", "1") != "0"
	publicURL := env("OTONO_PUBLIC_URL", "https://127.0.0.1:2087")
	if tlsOn && strings.HasPrefix(publicURL, "http://") {
		// Installs from before TLS wrote an http:// address; links in mail must match the port.
		publicURL = "https://" + strings.TrimPrefix(publicURL, "http://")
	}
	return Config{
		Addr:            env("OTONO_ADDR", "0.0.0.0:2087"),
		UserAddr:        userAddr(env("OTONO_USER_ADDR", "0.0.0.0:2083")),    // account panel; "off" turns it off
		LSAdminAddr:     userAddr(env("OTONO_LSADMIN_ADDR", "0.0.0.0:2089")), // LiteSpeed WebAdmin gate; "off" turns it off
		DSN:             dsn,
		PublicURL:       publicURL,
		CookieSecure:    tlsOn || env("OTONO_SECURE_COOKIES", "0") == "1",
		TLS:             tlsOn,
		TLSCert:         env("OTONO_TLS_CERT", ""),
		TLSKey:          env("OTONO_TLS_KEY", ""),
		SessionDuration: time.Duration(hours) * time.Hour,
		AdminPassword:   env("OTONO_ADMIN_PASSWORD", ""),
		AdminEmail:      env("OTONO_ADMIN_EMAIL", "admin@localhost"),
		PanelOnly:       env("OTONO_PANEL_ONLY", "0") == "1",
		DNSServers:      env("OTONO_DNS_SERVERS", ""),
		AccountServers:  env("OTONO_ACCOUNT_SERVERS", ""),
		OpenDNS:         env("OTONO_DNS_OPEN", "0") == "1",
		Setup:           env("OTONO_SETUP", "") == "wizard",
		Company:         env("OTONO_COMPANY", "Otono Hosting"),
		GeoIPPath:       env("OTONO_GEOIP_DB", "/var/lib/otono/geoip/dbip-country-lite.mmdb"),
	}
}

// userAddr turns "off" into "", which disables that listener.
func userAddr(v string) string {
	if v == "off" {
		return ""
	}
	return v
}

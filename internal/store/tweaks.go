package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Tweak settings (Admin, Server setup, Tweak settings): server-wide defaults and switches.
// Only settings that some code reads are listed here; each entry names its reader. Kind "link"
// entries hold no value: they point at the page that already owns that control.
// Values are stored in the settings table under "tweak.<key>".

// Tweak describes one setting: where it shows, its kind and limits, and who reads it.
type Tweak struct {
	Key     string   `json:"key"`
	Tab     string   `json:"tab"`
	Kind    string   `json:"kind"` // bool, int, enum, string, link
	Label   string   `json:"label"`
	Help    string   `json:"help,omitempty"`
	Default any      `json:"default,omitempty"`
	Min     int      `json:"min,omitempty"`
	Max     int      `json:"max,omitempty"`
	Unit    string   `json:"unit,omitempty"`
	Options []string `json:"options,omitempty"`
	Route   string   `json:"route,omitempty"`  // link: the page that owns the control
	Public  bool     `json:"public,omitempty"` // also served by GET /api/branding (login page, all roles)
	Reader  string   `json:"-"`                // where the value is used (kept honest by tweaks_test.go)
	Setting string   `json:"-"`                // storage key when it predates this page; else "tweak.<key>"
}

// storageKey is the settings-table key of the tweak.
func (t Tweak) storageKey() string {
	if t.Setting != "" {
		return t.Setting
	}
	return "tweak." + t.Key
}

var Tweaks = []Tweak{
	// Display
	{Key: "ui.stats_inodes", Tab: "Display", Kind: "bool", Default: true, Label: "Show the file count (inodes) on the account home page", Help: "Counted when the page opens (cached for 10 minutes); with a package inode limit it shows the limit too.", Reader: "api.accountOverview"},
	{Key: "ui.design", Tab: "Display", Kind: "enum", Default: "otono", Options: []string{"otono", "slate", "aurora", "smoked"}, Public: true, Label: "Panel design", Help: "otono: warm browns and cream (the original). slate: cool blue-grey. Both have a light and a dark mode. aurora and smoked: dark glass, over northern lights or over city lights at night. Applies to the admin, reseller and account panels and the login page. Every user can pick another one for themself with the design button in the top bar.", Reader: "web loadBrand"},
	{Key: "panel.company", Setting: "panel.company", Tab: "Display", Kind: "string", Default: "Otono Hosting", Label: "Company name", Help: "Shown under the welcome line on the admin and reseller home pages.", Reader: "api.dashboard"},

	// Domains and DNS
	{Key: "dns.spf_new_zones", Tab: "Domains", Kind: "bool", Default: true, Label: "Add an SPF record to new DNS zones", Help: "New zones get “v=spf1 a mx ~all”. Existing zones are not changed.", Reader: "api.newZoneRecords, worker mail.auth"},
	{Key: "dns.autoconfig_new_zones", Tab: "Domains", Kind: "bool", Default: true, Label: "Add autoconfig and autodiscover records to new DNS zones", Help: "Lets Thunderbird and Outlook find the mail server settings by themselves.", Reader: "api.newZoneRecords"},
	{Key: "domains.docroot_in_public_html", Tab: "Domains", Kind: "bool", Default: false, Label: "Keep new domains’ document roots inside public_html", Help: "When on, addon domains and subdomains must use a folder inside ~/public_html, and sites added by the admin go to ~/public_html/<domain>.", Reader: "api.createDomain, api.createSite"},
	{Key: "mail.dkim_new_domains", Tab: "Domains", Kind: "bool", Default: true, Label: "Enable DKIM signing for new mail domains", Help: "Generates a key and publishes the otono._domainkey record. Existing domains without a key also get one the next time the panel service starts.", Reader: "worker mail.auth"},
	{Key: "mail.dmarc_new_domains", Tab: "Domains", Kind: "bool", Default: true, Label: "Publish a DMARC policy for new mail domains", Help: "An existing _dmarc record is never replaced.", Reader: "worker mail.auth"},
	{Key: "mail.dmarc_policy", Tab: "Domains", Kind: "enum", Default: "quarantine", Options: []string{"none", "quarantine", "reject"}, Label: "DMARC policy for new mail domains", Help: "none only reports; quarantine sends failing mail to spam; reject refuses it.", Reader: "worker mail.auth"},
	// SSL
	{Key: "ssl.acme_key_type", Tab: "SSL", Kind: "enum", Default: "ecdsa", Options: []string{"ecdsa", "rsa"}, Label: "Key type for new AutoSSL and Let's Encrypt certificates", Help: "ECDSA keys are smaller and faster; RSA (2048 bit) suits very old clients. Existing certificates keep their key type when they renew.", Reader: "worker ssl.issue, worker ssl.hostname"},
	{Key: "ssl.selfsigned_new_domains", Tab: "SSL", Kind: "bool", Default: false, Label: "Give new sites a self-signed certificate until a real one is issued", Help: "HTTPS answers at once (browsers warn) instead of not at all. AutoSSL or Issue replaces it; it is never used for mail.", Reader: "worker site.apply"},

	{Key: "link.dns_cluster", Tab: "Domains", Kind: "link", Route: "dnscluster", Label: "Nameservers and DNS cluster"},

	// Mail
	{Key: "mail.mailbox_default_quota_mb", Tab: "Mail", Kind: "int", Default: 0, Min: 0, Max: 4194304, Unit: "MB", Public: true, Label: "Default quota for new mailboxes", Help: "Prefilled in the Create mailbox form. 0 means unlimited.", Reader: "web create-mailbox form"},
	{Key: "mail.send_from_account_ip", Tab: "Mail", Kind: "bool", Default: false, Label: "Send mail from the account's IP address", Help: "Mail with a sender at one of an account's mail domains leaves over IPv4 from the account's own address, when that address is on this server. Bounces, subdomain senders and IPv6 deliveries still use the server's address. First give each address a reverse DNS name and make sure each domain's SPF covers it (the default SPF does when the domain's A record is the account address).", Reader: "worker mail.senderips"},
	{Key: "link.mail_scanners", Tab: "Mail", Kind: "link", Route: "mailserver#spam-checks", Label: "Spam filtering and greylisting"},
	{Key: "link.mail_postfix", Tab: "Mail", Kind: "link", Route: "mailserver#postfix-settings", Label: "Postfix settings"},
	{Key: "link.mail_send_limits", Tab: "Mail", Kind: "link", Route: "mailserver#smtp-checks", Label: "Hourly send limit per domain and spammer detection (SMTP checks)"},
	{Key: "link.mail_smtp", Tab: "Mail", Kind: "link", Route: "securitycenter#smtp-restriction", Label: "Restrict outgoing SMTP to the mail system"},

	// Packages
	{Key: "packages.default_disk_mb", Tab: "Packages", Kind: "int", Default: 10240, Min: 0, Max: 104857600, Unit: "MB", Public: true, Label: "Default disk quota for new packages", Help: "Prefilled in the New package form. 0 means unlimited.", Reader: "web new-package forms (admin, reseller)"},
	{Key: "packages.default_bandwidth_mb", Tab: "Packages", Kind: "int", Default: 102400, Min: 0, Max: 104857600, Unit: "MB", Public: true, Label: "Default monthly bandwidth for new packages", Help: "Prefilled in the New package form. 0 means unlimited.", Reader: "web new-package forms (admin, reseller)"},
	{Key: "accounts.suspend_over_bandwidth", Tab: "Packages", Kind: "bool", Default: false, Label: "Suspend an account that is over its monthly bandwidth", Help: "The traffic is counted every 6 hours. The account comes back by itself with the count after the month ends, after it gets a higher limit, or after this is switched off. An account you marked “prevent unsuspend” stays suspended. Off: the owner and you only get a notice.", Reader: "metricssched countUsage"},
	{Key: "link.features", Tab: "Packages", Kind: "link", Route: "features", Label: "Feature lists (what each package may use)"},

	// Security
	{Key: "accounts.default_shell", Tab: "Security", Kind: "enum", Default: "jailed", Options: []string{"normal", "jailed", "disabled"}, Label: "Shell access for new accounts", Help: "Applied when an account is created; change single accounts under Accounts › Shell access.", Reader: "worker account.provision"},
	{Key: "security.login_autocomplete", Tab: "Security", Kind: "bool", Default: true, Public: true, Label: "Let browsers save and fill panel logins", Help: "Off asks browsers not to fill in the login form.", Reader: "web login form"},
	{Key: "security.bind_session_ip", Tab: "Security", Kind: "bool", Default: false, Label: "Bind panel sessions to the address they signed in from", Help: "A session used from another IP address is signed out. Users whose address changes often (mobile networks) then sign in more often.", Reader: "api.sessionFromRequest"},
	{Key: "security.password_reset_email", Tab: "Security", Kind: "bool", Default: false, Public: true, Label: "Let account users and sub-users reset a forgotten password by e-mail", Help: "The login page offers a one-time link, valid for one hour, sent to the user's e-mail address. Administrators and resellers are never reset this way.", Reader: "api.passwordReset, web login form"},
	{Key: "link.security_center", Tab: "Security", Kind: "link", Route: "securitycenter", Label: "Security center (fork bomb protection, compilers, SMTP restriction)"},
	{Key: "link.isolation", Tab: "Security", Kind: "link", Route: "isolation", Label: "Isolation (account limits, live usage, /proc hiding, closed homes)"},
	{Key: "link.password_policy", Tab: "Security", Kind: "link", Route: "passwordpolicy", Label: "Password policy"},
	{Key: "link.two_factor", Tab: "Security", Kind: "link", Route: "2fa", Label: "Two-factor authentication"},

	// Redirection
	{Key: "ui.logout_redirect_url", Tab: "Redirection", Kind: "string", Default: "", Public: true, Label: "Page to open after logout", Help: "An http:// or https:// address. Empty shows the login form again.", Reader: "web logout"},

	// Notifications, system
	{Key: "link.notifications", Tab: "Notifications", Kind: "link", Route: "notifications", Label: "Which events send e-mail, and the sender address"},
	{Key: "link.monitoring", Tab: "Notifications", Kind: "link", Route: "metrics#monitoring-settings", Label: "Disk and memory alert thresholds"},
	{Key: "files.trash_days", Tab: "System", Kind: "int", Default: 0, Min: 0, Max: 365, Unit: "days", Label: "Keep files deleted in the File Manager in a trash folder for", Help: "0 deletes at once. Otherwise deleted files go to ~/.trash (they still count toward the disk quota) and are removed after this many days.", Reader: "api file delete, agent trash purge"},
	{Key: "system.history_days", Tab: "System", Kind: "int", Default: 180, Min: 0, Max: 3650, Unit: "days", Label: "Keep finished jobs, notifications and finished transfers for", Help: "Older ones are deleted once an hour, with their logs. 0 keeps them all.", Reader: "worker pruneHistory"},
	{Key: "system.audit_log_days", Tab: "System", Kind: "int", Default: 0, Min: 0, Max: 3650, Unit: "days", Label: "Keep the audit log for", Help: "0 keeps every entry. Older entries are deleted once an hour; the check of the log then starts at the oldest entry that is left.", Reader: "worker pruneHistory"},
	{Key: "webhooks.allow_local", Tab: "System", Kind: "bool", Default: false, Label: "Webhooks to local addresses", Help: "Off, a webhook is not sent to this server itself or to a private network address (127.0.0.1, 10.x, 192.168.x, 169.254.x and the like). Turn it on only when the receiver runs there.", Reader: "webhooks guardDial, api validWebhook"},
	{Key: "system.background_io", Tab: "System", Kind: "enum", Default: "normal", Options: []string{"normal", "low", "idle"}, Label: "CPU and disk priority of backups and statistics", Help: "low runs them at nice 10 and best-effort I/O priority 7; idle uses disk only when nothing else does (can make backups much slower on a busy server).", Reader: "worker backup.create, api.statsFor"},
	{Key: "redis.memory_mb", Tab: "System", Kind: "int", Default: 64, Min: 16, Max: 4096, Unit: "MB", Label: "Memory of an account's own Redis", Help: "Each account whose feature list has Redis may start its own Redis with this limit; the oldest entries leave when it is full. A running Redis restarts with a new limit, which empties it: visitors signed in through Redis sessions are signed out. Count the limit times the number of accounts against the server's memory.", Reader: "api accountRedis"},
	{Key: "link.nginx", Tab: "System", Kind: "link", Route: "serverconfig#web-server", Label: "nginx limits (maximum upload size, timeouts)"},
	{Key: "link.backups", Tab: "System", Kind: "link", Route: "backups", Label: "Backup schedule and retention"},
}

// TweakByKey finds a tweak by its key.
func TweakByKey(key string) (Tweak, bool) {
	for _, t := range Tweaks {
		if t.Key == key {
			return t, true
		}
	}
	return Tweak{}, false
}

// ValidateTweak checks a value for key and returns it in its stored form.
func ValidateTweak(key string, value any) (any, error) {
	t, ok := TweakByKey(key)
	if !ok || t.Kind == "link" {
		return nil, fmt.Errorf("unknown setting %q", key)
	}
	switch t.Kind {
	case "bool":
		b, ok := value.(bool)
		if !ok {
			return nil, fmt.Errorf("%s: true or false", t.Label)
		}
		return b, nil
	case "int":
		var n int
		switch v := value.(type) {
		case float64:
			if v != float64(int(v)) {
				return nil, fmt.Errorf("%s: a whole number", t.Label)
			}
			n = int(v)
		case int:
			n = v
		default:
			return nil, fmt.Errorf("%s: a whole number", t.Label)
		}
		if n < t.Min || n > t.Max {
			return nil, fmt.Errorf("%s: between %d and %d", t.Label, t.Min, t.Max)
		}
		return n, nil
	case "enum":
		s, _ := value.(string)
		for _, o := range t.Options {
			if s == o {
				return s, nil
			}
		}
		return nil, fmt.Errorf("%s: one of %s", t.Label, strings.Join(t.Options, ", "))
	case "string":
		s, ok := value.(string)
		if !ok {
			return nil, fmt.Errorf("%s: text", t.Label)
		}
		s = strings.TrimSpace(s)
		if len(s) > 500 || strings.ContainsAny(s, "\r\n\t<>\"") {
			return nil, fmt.Errorf("%s: up to 500 characters, no line breaks, quotes or < >", t.Label)
		}
		if key == "ui.logout_redirect_url" && s != "" {
			u, err := url.Parse(s)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || len(s) > 500 {
				return nil, errors.New("Page to open after logout: an http:// or https:// address")
			}
		}
		return s, nil
	}
	return nil, fmt.Errorf("unknown setting %q", key)
}

// TweakValue is the stored value of key, or its default when unset or invalid.
func (s *Store) TweakValue(key string) any {
	t, ok := TweakByKey(key)
	if !ok {
		return nil
	}
	if v := s.Setting(t.storageKey(), nil); v != nil {
		if valid, err := ValidateTweak(key, v); err == nil {
			return valid
		}
	}
	return t.Default
}

// TweakBool, TweakString and TweakInt return the typed value. A value of another kind
// gives the zero value.
func (s *Store) TweakBool(key string) bool     { b, _ := s.TweakValue(key).(bool); return b }
func (s *Store) TweakString(key string) string { v, _ := s.TweakValue(key).(string); return v }
func (s *Store) TweakInt(key string) int       { n, _ := s.TweakValue(key).(int); return n }

// TweakIntChecked is TweakInt for work that must not act on the default after a failed read.
func (s *Store) TweakIntChecked(key string) (int, error) {
	t, ok := TweakByKey(key)
	if !ok {
		return 0, errors.New("unknown setting " + key)
	}
	value := t.Default
	var raw []byte
	err := s.DB.QueryRow("SELECT setting_value FROM settings WHERE setting_key=?", t.storageKey()).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	var stored any
	if err == nil && json.Unmarshal(raw, &stored) == nil {
		if valid, err := ValidateTweak(key, stored); err == nil {
			value = valid
		}
	}
	n, _ := value.(int)
	return n, nil
}

// SetTweak validates and stores a value; it returns the stored form.
func (s *Store) SetTweak(key string, value any) (any, error) {
	valid, err := ValidateTweak(key, value)
	if err != nil {
		return nil, err
	}
	t, _ := TweakByKey(key)
	return valid, s.SetSetting(t.storageKey(), valid)
}

// PublicTweaks: the values the login page and every signed-in role may read.
func (s *Store) PublicTweaks() map[string]any {
	tweaks, _ := s.PublicTweaksWith()
	return tweaks
}

// PublicTweaksWith is PublicTweaks plus the settings of the given keys (absent when not set), in
// one query: the sign-in page asks for them without a session, on every visit.
func (s *Store) PublicTweaksWith(keys ...string) (tweaks, settings map[string]any) {
	tweaks, settings = map[string]any{}, map[string]any{}
	ask := []any{}
	for _, key := range keys {
		ask = append(ask, key)
	}
	for _, t := range Tweaks {
		if t.Public {
			tweaks[t.Key] = t.Default
			ask = append(ask, t.storageKey())
		}
	}
	if len(ask) == 0 {
		return
	}
	stored := map[string]any{}
	rows, err := s.DB.Query("SELECT setting_key,setting_value FROM settings WHERE setting_key IN (?"+strings.Repeat(",?", len(ask)-1)+")", ask...)
	if err != nil {
		return // as Setting: a value that cannot be read is the default
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var raw []byte
		var value any
		if rows.Scan(&key, &raw) == nil && json.Unmarshal(raw, &value) == nil && value != nil {
			stored[key] = value
		}
	}
	for _, key := range keys {
		if v, ok := stored[key]; ok {
			settings[key] = v
		}
	}
	for _, t := range Tweaks {
		if v, ok := stored[t.storageKey()]; ok && t.Public {
			if valid, err := ValidateTweak(t.Key, v); err == nil {
				tweaks[t.Key] = valid
			}
		}
	}
	return
}

// Package store is the control plane's database layer. It opens MariaDB, runs the
// embedded migrations, seeds the first rows, and holds the helpers several packages
// share: settings, the audit log and feature lists.
package store

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"
	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/security"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Store wraps the database handle. Most callers run their own SQL on DB.
type Store struct{ DB *sql.DB }

type User struct {
	ID          int64      `json:"id"`
	Username    string     `json:"username"`
	Email       string     `json:"email"`
	Role        string     `json:"role"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"createdAt"`
	LastLoginAt *time.Time `json:"lastLoginAt,omitempty"`
}

type Package struct {
	ID             int64  `json:"id"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	DiskMB         int64  `json:"diskMb"`
	BandwidthMB    int64  `json:"bandwidthMb"`
	MaxDomains     int    `json:"maxDomains"`
	MaxEmail       int    `json:"maxEmail"`
	MaxDatabases   int    `json:"maxDatabases"`
	MaxFTP         int    `json:"maxFtp"`
	MaxCron        int    `json:"maxCron"`
	PHPMemoryMB    int    `json:"phpMemoryMb"`
	LVECPUPct      int    `json:"lveCpuPct"`
	LVEMemoryMB    int    `json:"lveMemoryMb"`
	LVEIOPS        int    `json:"lveIops"`
	LVEIOMbps      int    `json:"lveIoMbps"`
	IsDefault      bool   `json:"isDefault"`
	FeatureListID  int64  `json:"featureListId"`
	FeatureList    string `json:"featureList"`
	MaxInodes      int    `json:"maxInodes"`
	MaxProcesses   int    `json:"maxProcesses"`
	EntryProcesses int    `json:"entryProcesses"`
	ResellerID     int64  `json:"resellerId"`
	// Mail an hour from the account's own programs: nil is the server-wide number, 0 no limit.
	MailPerHour *int `json:"mailPerHour"`
}

// NodeKeyName selects the name a server's keys are filed under: its first one (migration 126).
const NodeKeyName = "COALESCE(NULLIF(key_name,''),name)"

type Node struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	Hostname    string     `json:"hostname"`
	Role        string     `json:"role"`
	Endpoint    string     `json:"endpoint"`
	Fingerprint string     `json:"fingerprint"`
	Status      string     `json:"status"`
	IsLocal     bool       `json:"isLocal"`
	LastSeenAt  *time.Time `json:"lastSeenAt,omitempty"`
	Address     string     `json:"address"`
	// InternalAddress: Address is one of a private network, which no visitor can reach.
	InternalAddress bool `json:"internalAddress,omitempty"`
	NewAccounts     bool `json:"newAccounts"` // whether new accounts may be placed on it
	// JoinStep is what a joining server last reported; Accounts is how many accounts live on it.
	JoinStep string `json:"joinStep,omitempty"`
	Accounts int    `json:"accounts"`
	// Version is the agent's, as last answered ("" for the panel's own server or no answer yet).
	Version string `json:"version,omitempty"`
	// CertExpiresAt is when the certificate between the panel and this server ends.
	CertExpiresAt *time.Time `json:"certExpiresAt,omitempty"`
	// ReplacedBy names the server that took the place of one that is gone.
	ReplacedBy string `json:"replacedBy,omitempty"`
}

type Account struct {
	ID               int64      `json:"id"`
	UserID           int64      `json:"userId"`
	PackageID        int64      `json:"packageId"`
	NodeID           int64      `json:"nodeId"`
	FeatureListID    int64      `json:"featureListId"`
	Domain           string     `json:"domain"`
	Username         string     `json:"username"`
	OwnerEmail       string     `json:"ownerEmail"`
	HomeDir          string     `json:"homeDir"`
	Status           string     `json:"status"`
	SuspendReason    string     `json:"suspendReason"`
	PreventUnsuspend bool       `json:"preventUnsuspend"`
	DiskUsedMB       int64      `json:"diskUsedMb"`
	BandwidthUsedMB  int64      `json:"bandwidthUsedMb"`
	Notes            string     `json:"notes"`
	Package          string     `json:"package"`
	Node             string     `json:"node"`
	FeatureList      string     `json:"featureList"`
	ResellerID       *int64     `json:"resellerId,omitempty"`
	Reseller         string     `json:"reseller,omitempty"`
	IPAddress        string     `json:"ipAddress"`
	QuotaOverrideMB  *int64     `json:"quotaOverrideMb,omitempty"`
	QuotaEnforced    bool       `json:"quotaEnforced"`
	QuotaNote        string     `json:"quotaNote,omitempty"`
	SuspendedAt      *time.Time `json:"suspendedAt,omitempty"`
	TerminatedAt     *time.Time `json:"terminatedAt,omitempty"`
	ProvisionedAt    *time.Time `json:"provisionedAt,omitempty"`
	ProvisionError   string     `json:"provisionError,omitempty"`
	CreatedAt        time.Time  `json:"createdAt"`
	HasAddons        bool       `json:"hasAddons,omitempty"` // only in the accounts list
}

type Feature struct {
	Key      string `json:"key"`
	Name     string `json:"name"`
	Category string `json:"category"`
}

type FeatureList struct {
	ID             int64           `json:"id"`
	Name           string          `json:"name"`
	Preset         string          `json:"preset"`
	GlobalDisabled bool            `json:"globalDisabled"`
	Items          map[string]bool `json:"items"`
	AccountCount   int             `json:"accountCount"`
	PackageCount   int             `json:"packageCount"`
}

// UnavailableFeatures are catalog placeholders that do not yet have a working
// handler. They remain visible in the Feature Manager so the gap is explicit,
// but effective feature maps always report them as disabled.
var UnavailableFeatures = map[string]bool{
	"spam_box":  true,
	"api_shell": true,
	"sitejet":   true, "ai_assistant": true, "site_quality": true,
	"ftp_settings": true,
}

// FeatureAvailable reports whether a feature has a working handler.
func FeatureAvailable(key string) bool { return !UnavailableFeatures[key] }

// FeatureDefault is what a feature list starts with, and what counts while a list has no row for the
// feature. Containers and Redis start off: an administrator turns them on per list
// (docs/CONTAINERS.md, docs/REDIS.md), because each one costs the server memory.
func FeatureDefault(key string) bool {
	return FeatureAvailable(key) && key != "containers" && key != "redis"
}

// FeatureCatalogView is the catalog as the Feature Manager shows it, with the available flag.
func FeatureCatalogView() []map[string]any {
	items := make([]map[string]any, 0, len(FeatureCatalog))
	for _, feature := range FeatureCatalog {
		items = append(items, map[string]any{"key": feature.Key, "name": feature.Name, "category": feature.Category, "available": FeatureAvailable(feature.Key)})
	}
	return items
}

// FeatureCatalog lists every feature a feature list can switch. The keys are stored
// in feature_items.
var FeatureCatalog = []Feature{
	{"databases", "Databases", "Files"},
	{"ip_blocker", "IP Blocker", "Security"},
	{"file_manager", "File Manager", "Files"},
	{"mail_accounts", "Email Accounts", "Email"},
	{"ssl_certificates", "SSL/TLS", "Security"},
	{"metrics", "Metrics", "Statistics"},
	{"addon_domains", "Addon Domains", "Domains"},
	{"alias_domains", "Alias Domains", "Domains"},
	{"subdomains", "Subdomains", "Domains"},
	{"redirects", "Redirects", "Domains"},
	{"advanced_zone_editor", "Advanced Zone Editor", "Domains"},
	{"zone_editor", "Zone Editor", "Domains"},
	{"modsecurity_waf", "ModSecurity WAF", "Security"},
	{"malware_scanner", "Malware Scanner", "Security"},
	{"nodejs_apps", "Node.js App Hosting", "Software"},
	{"python_apps", "Python App Hosting", "Software"},
	{"wordpress_installer", "WordPress Installer", "Software"},
	{"browser_terminal", "Browser Terminal", "Software"},
	{"spamassassin", "Apache SpamAssassin", "Email"},
	{"spam_box", "Spam Box", "Email"},
	{"boxtrapper", "BoxTrapper", "Email"},
	{"email_archiving", "Email Archiving", "Email"},
	{"email_routing", "Email Routing (MX Entry)", "Email"},
	{"forwarders", "Forwarder Manager", "Email"},
	{"greylisting", "Greylisting", "Email"},
	{"calendar_delegation", "Calendar Delegation", "Email"},
	{"backup_manager", "Backup Manager", "Files"},
	{"ftp_accounts", "FTP Account Manager", "Files"},
	{"ftp_settings", "FTP Settings", "Files"},
	{"directory_privacy", "Directory Privacy", "Files"},
	{"disk_usage", "Disk Usage Viewer", "Files"},
	{"app_manager", "Application Manager", "Software"},
	{"app_catalog", "Application Catalog", "Software"},
	{"containers", "Containers and AI apps", "Software"},
	{"perl_modules", "Perl Modules", "Software"},
	{"pear_packages", "PHP PEAR Packages", "Software"},
	{"php_selectors", "PHP version selector", "Software"},
	{"nginx_cache", "NGINX Caching", "Software"},
	{"lscache", "LiteSpeed Cache", "Software"},
	{"redis", "Redis (own object cache)", "Software"},
	{"api_shell", "API Shell", "Software"},
	{"api_tokens", "API Tokens", "Software"},
	{"subusers", "Extra users of an account", "Security"},
	{"cron_jobs", "Cron Jobs", "Software"},
	{"autossl", "AutoSSL", "Security"},
	{"ssh_access", "SSH Access", "Security"},
	{"hotlink_protection", "Hotlink Protection", "Security"},
	{"error_pages", "Error Pages", "Advanced"},
	{"indexes", "Indexes", "Advanced"},
	{"mime_types", "MIME Types", "Advanced"},
	{"network_tools", "Track DNS / Network Tools", "Advanced"},
	{"optimize_website", "Optimize Website", "Software"},
	{"default_address", "Default Address", "Email"},
	{"mailing_lists", "Mailing Lists", "Email"},
	{"email_encryption", "Encryption (GPG)", "Email"},
	{"web_disk", "Web Disk", "Files"},
	{"two_factor", "Two-Factor Authentication", "Security"},
	{"awstats", "AWStats", "Statistics"},
	{"analog_stats", "Analog Stats", "Statistics"},
	{"bandwidth", "Bandwidth", "Statistics"},
	{"raw_access", "Raw Access Logs", "Statistics"},
	{"sitejet", "Sitejet Builder", "Others"},
	{"ai_assistant", "AI Assistant", "Others"},
	{"site_quality", "Site Quality Monitoring", "Others"},
}

// SeedFeatures creates the three built-in feature lists and adds any catalog feature
// they lack. INSERT IGNORE keeps the choices an administrator already made.
func (s *Store) SeedFeatures() error {
	presets := []struct {
		Name           string
		Preset         string
		GlobalDisabled bool
	}{
		{"default", "default", false},
		{"Mail Only", "mail_only", false},
		{"disabled", "disabled", true},
	}
	for _, preset := range presets {
		if _, err := s.DB.Exec(`INSERT IGNORE INTO feature_lists(name,preset,global_disabled) VALUES (?,?,?)`,
			preset.Name, preset.Preset, preset.GlobalDisabled); err != nil {
			return err
		}
		var listID int64
		if err := s.DB.QueryRow("SELECT id FROM feature_lists WHERE name=?", preset.Name).Scan(&listID); err != nil {
			return err
		}
		for _, feature := range FeatureCatalog {
			enabled := FeatureDefault(feature.Key)
			if preset.Preset == "disabled" {
				enabled = false
			}
			if preset.Preset == "mail_only" {
				enabled = FeatureAvailable(feature.Key) && feature.Category == "Email"
			}
			if _, err := s.DB.Exec(`INSERT IGNORE INTO feature_items(list_id,feature_key,enabled) VALUES (?,?,?)`, listID, feature.Key, enabled); err != nil {
				return err
			}
		}
	}
	return nil
}

type Site struct {
	ID           int64  `json:"id"`
	AccountID    int64  `json:"accountId"`
	NodeID       int64  `json:"nodeId"`
	Domain       string `json:"domain"`
	Type         string `json:"type"`
	DocumentRoot string `json:"documentRoot"`
	PHPVersion   string `json:"phpVersion"`
	Engine       string `json:"engine"`
	Status       string `json:"status"`
	Account      string `json:"account"`
}

type Database struct {
	ID          int64    `json:"id"`
	AccountID   int64    `json:"accountId"`
	Engine      string   `json:"engine"`
	Name        string   `json:"name"`
	Username    string   `json:"username"`
	Status      string   `json:"status"`
	Account     string   `json:"account"`
	Charset     string   `json:"charset"`
	RemoteHosts []string `json:"remoteHosts"`
	ServerID    int64    `json:"serverId"` // 0: the panel's own server
	Host        string   `json:"host"`     // what an app puts in its settings
	TLS         bool     `json:"tls"`
}

type Reseller struct {
	ID              int64    `json:"id"`
	UserID          int64    `json:"userId"`
	Username        string   `json:"username"`
	Email           string   `json:"email"`
	Company         string   `json:"company"`
	Status          string   `json:"status"`
	MaxAccounts     int      `json:"maxAccounts"`
	MaxDiskMB       int64    `json:"maxDiskMb"`
	MaxBandwidthMB  int64    `json:"maxBandwidthMb"`
	Nameserver1     string   `json:"nameserver1"`
	Nameserver2     string   `json:"nameserver2"`
	Privileges      []string `json:"privileges"`
	AccountCount    int      `json:"accountCount"`
	DiskUsedMB      int64    `json:"diskUsedMb"`
	BandwidthUsedMB int64    `json:"bandwidthUsedMb"`
	IPs             []string `json:"ips"`
}

type DNSZone struct {
	ID         int64  `json:"id"`
	AccountID  int64  `json:"accountId"`
	NodeID     int64  `json:"nodeId"`
	Domain     string `json:"domain"`
	PrimaryNS  string `json:"primaryNs"`
	AdminEmail string `json:"adminEmail"`
	Serial     int64  `json:"serial"`
	Status     string `json:"status"`
	Account    string `json:"account"`
	Records    int    `json:"records"`
	DNSSEC     bool   `json:"dnssec"`
	DDNS       bool   `json:"ddns"`
	DDNSKey    string `json:"ddnsKey,omitempty"`
}

type DNSRecord struct {
	ID       int64  `json:"id"`
	ZoneID   int64  `json:"zoneId"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Content  string `json:"content"`
	TTL      int    `json:"ttl"`
	Priority int    `json:"priority"`
	Status   string `json:"status"`
}

type Backup struct {
	ID            int64      `json:"id"`
	AccountID     int64      `json:"accountId"`
	Account       string     `json:"account"`
	Username      string     `json:"username"` // kept when the account is terminated (AccountID 0)
	Type          string     `json:"type"`
	Kind          string     `json:"kind"`
	Status        string     `json:"status"`
	Uploads       int        `json:"uploads"`
	Pinned        bool       `json:"pinned"`
	Path          string     `json:"path"`
	EncryptedPath string     `json:"encryptedPath"`
	ArchivePath   string     `json:"archivePath"`
	ArchiveFormat string     `json:"archiveFormat"`
	SizeMB        float64    `json:"sizeMb"`
	Checksum      string     `json:"checksum"`
	Error         string     `json:"error"`
	CreatedAt     time.Time  `json:"createdAt"`
	FinishedAt    *time.Time `json:"finishedAt,omitempty"`
}

type Job struct {
	ID         int64      `json:"id"`
	Type       string     `json:"type"`
	Status     string     `json:"status"`
	Error      string     `json:"error"`
	Server     string     `json:"server,omitempty"` // the name of the server it runs on; "" when it is about none in particular
	CreatedAt  time.Time  `json:"createdAt"`
	StartedAt  *time.Time `json:"startedAt,omitempty"`
	FinishedAt *time.Time `json:"finishedAt,omitempty"`
}

type AuditLog struct {
	ID         int64     `json:"id"`
	ActorName  string    `json:"actorName"`
	Action     string    `json:"action"`
	TargetType string    `json:"targetType"`
	TargetID   string    `json:"targetId"`
	Metadata   string    `json:"metadata"`
	Hash       string    `json:"hash"`
	CreatedAt  time.Time `json:"createdAt"`
}

// Open connects, migrates and seeds. otonod does not start without a current schema.
func Open(cfg config.Config) (*Store, error) {
	if cfg.DSN == "" {
		return nil, fmt.Errorf("OTONO_DB_DSN is required")
	}
	// Every session in UTC: columns filled by DEFAULT CURRENT_TIMESTAMP are compared with
	// UTC_TIMESTAMP() and read as UTC, which is wrong on a server set to another time zone.
	dsn, err := mysql.ParseDSN(cfg.DSN)
	if err != nil {
		return nil, fmt.Errorf("OTONO_DB_DSN: %w", err)
	}
	if dsn.Params == nil {
		dsn.Params = map[string]string{}
	}
	dsn.Params["time_zone"] = "'+00:00'"
	db, err := sql.Open("mysql", dsn.FormatDSN())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(15)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// A failed open closes its pool: otonod retries every few seconds in recovery mode.
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, err
	}
	s := &Store{DB: db}
	if err := s.Migrate(); err != nil {
		db.Close()
		return nil, err
	}
	if err := s.Seed(cfg); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Migrate runs every embedded .sql file that is not yet in schema_migrations, in name
// order. Statements run one by one and outside a transaction (MariaDB commits DDL at
// once), so a file that fails half way stays half applied.
func (s *Store) Migrate() error {
	if _, err := s.DB.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version VARCHAR(64) PRIMARY KEY,
		applied_at DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
	)`); err != nil {
		return err
	}
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		var count int
		if err := s.DB.QueryRow("SELECT COUNT(*) FROM schema_migrations WHERE version = ?", entry.Name()).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			continue
		}
		raw, err := migrations.ReadFile("migrations/" + entry.Name())
		if err != nil {
			return err
		}
		// Comment lines go first: a ';' inside a comment would split a statement.
		lines := []string{}
		for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "--") {
				lines = append(lines, line)
			}
		}
		for _, statement := range strings.Split(strings.Join(lines, "\n"), ";") {
			if strings.TrimSpace(statement) == "" {
				continue
			}
			if _, err := s.DB.Exec(statement); err != nil {
				return fmt.Errorf("migration %s: %w", entry.Name(), err)
			}
		}
		if _, err := s.DB.Exec("INSERT INTO schema_migrations(version) VALUES (?)", entry.Name()); err != nil {
			return err
		}
	}
	return nil
}

// Seed creates what an empty database needs: the admin user, a starter package, the
// local node, the feature lists and the default settings. Existing rows are left alone.
func (s *Store) Seed(cfg config.Config) error {
	var count int
	if err := s.DB.QueryRow("SELECT COUNT(*) FROM users").Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		if cfg.AdminPassword == "" {
			return fmt.Errorf("OTONO_ADMIN_PASSWORD is required to create the initial administrator")
		}
		hash, err := security.HashPassword(cfg.AdminPassword)
		if err != nil {
			return err
		}
		res, err := s.DB.Exec(`INSERT INTO users(username,email,password_hash,role,status) VALUES ('admin',?,?,'admin','active')`, cfg.AdminEmail, hash)
		if err != nil {
			return err
		}
		_, _ = res.LastInsertId()
	}
	var pkgCount int
	if err := s.DB.QueryRow("SELECT COUNT(*) FROM packages").Scan(&pkgCount); err != nil {
		return err
	}
	if pkgCount == 0 {
		_, err := s.DB.Exec(`INSERT INTO packages(name,description,disk_mb,bandwidth_mb,max_domains,max_email,max_databases,max_ftp,max_cron,php_memory_mb,lve_cpu_pct,lve_memory_mb,lve_iops,is_default)
			VALUES ('Starter','Default starter package',10240,102400,5,10,5,5,5,256,100,1024,1024,1)`)
		if err != nil {
			return err
		}
	}
	var nodeCount int
	if err := s.DB.QueryRow("SELECT COUNT(*) FROM nodes").Scan(&nodeCount); err != nil {
		return err
	}
	if nodeCount == 0 {
		role := "edge"
		if cfg.PanelOnly {
			role = panelRole
		}
		_, err := s.DB.Exec(`INSERT INTO nodes(name,hostname,role,endpoint,status,is_local,new_accounts) VALUES ('control-1','localhost',?,'unix:///run/otono/agent.sock','unknown',1,?)`, role, !cfg.PanelOnly)
		if err != nil {
			return err
		}
		first := map[string]any{}
		if planned := addressList(cfg.DNSServers); len(planned) > 0 {
			first[PlannedDNSKey] = planned
		}
		if planned := addressList(cfg.AccountServers); len(planned) > 0 {
			first[PlannedAccountsKey] = planned
		}
		if cfg.OpenDNS {
			first[OpenDNSKey] = true
		}
		if cfg.Setup {
			first[SetupKey] = Setup{Status: SetupOpen, Choices: SetupChoices{AccountServers: []string{}, DNSServers: []string{}}, Steps: []SetupStep{}}
		}
		for key, value := range first {
			if err := s.SetSetting(key, value); err != nil {
				return err
			}
		}
	}
	if err := s.SeedFeatures(); err != nil {
		return err
	}
	for key, value := range map[string]any{
		"panel.company":             cfg.Company,
		"panel.support_email":       "support@localhost",
		"server.default_php":        "8.3",
		"server.default_web_server": "nginx",
	} {
		raw, _ := json.Marshal(value)
		_, _ = s.DB.Exec("INSERT IGNORE INTO settings(setting_key,setting_value) VALUES (?,?)", key, raw)
	}
	return nil
}

// Close closes the database pool.
func (s *Store) Close() error { return s.DB.Close() }

// controlNode picks the node the panel itself runs on. Every caller that means "this
// server" goes through it: "the first node" and "the local node" were two queries that
// name the same row only while the panel's node has the lowest id.
const controlNode = "FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1"

// ControlEndpoint writes the agent endpoint of the panel's own node into dst. It is for
// work that belongs to the panel's server (its update, its certificate, its backup); work
// for an account, a site or a zone uses that row's node_id instead.
func (s *Store) ControlEndpoint(dst *string) error {
	if err := s.DB.QueryRow("SELECT endpoint " + controlNode).Scan(dst); err != nil {
		return fmt.Errorf("the panel's own node: %w", err)
	}
	return nil
}

// DNSRole is nodes.role of a server that only answers DNS (docs/REMOTE_NODES.md): a name server and
// the agent, no accounts. Every query for a server's web, mail or databases leaves it out.
const DNSRole = "dns"

// PlannedDNSKey is the setting with the addresses of the DNS servers that the installer was told of.
const PlannedDNSKey = "dns.planned_servers"

// CommonStackKey is the setting with the web server chosen for all servers for accounts; "" when
// each was switched by itself. A server that joins gets it.
const CommonStackKey = "web.stack.common"

// CommonCRSKey says that ModSecurity with the OWASP rules is on for all servers for accounts.
const CommonCRSKey = "waf.crs.everywhere"

// OwnCRSOffKey lists the ids of the servers where the rules were turned off for that server alone:
// a change for all servers leaves them out.
const OwnCRSOffKey = "waf.crs.offServers"

// panelRole is nodes.role of the panel's own server when it was installed for the panel only.
const panelRole = "panel"

// ErrNoHosting: a setting of a service that neither the panel's server nor any other has.
var ErrNoHosting = errors.New("the panel's server has no mailboxes, DNS or FTP of its own: add a server first (Servers page)")

// PanelOnly reports whether the panel's own server was installed for the panel only
// (install.sh --panel-only): Apache, PHP, MariaDB and Postfix, but no Dovecot, BIND, Pure-FTPd.
// heldBackOps is what the panel still asks of a server that was replaced as lost: whether it
// answers, and the closing of what moved away from it (api withdrawMovedZones, worker closeReturned).
var heldBackOps = map[string]bool{"node.ping": true, "job.progress": true, "dns.remove": true, "account.suspend": true}

// HeldBack is the guard of every agent call (agent.SetCallGuard): a server that was replaced as lost
// takes no other command until it is taken back or removed, whichever handler or job asks.
func (s *Store) HeldBack(endpoint, op string) error {
	if heldBackOps[op] {
		return nil
	}
	var name string
	// A read that fails lets the call through: the guard must not stop every server when the database stumbles.
	if s.DB.QueryRow("SELECT name FROM nodes WHERE endpoint=? AND replaced_by IS NOT NULL AND is_local=0", endpoint).Scan(&name) != nil {
		return nil
	}
	return errors.New(name + " was replaced and is held back: take it back or remove it on the Servers page first")
}

func (s *Store) PanelOnly() bool {
	var role string
	return s.DB.QueryRow("SELECT role "+controlNode).Scan(&role) == nil && role == panelRole
}

// accountOps are operations about accounts, which a server for the panel only does not have.
var accountOps = map[string]bool{"calendar.share": true, "config.file": true, "database.remote-service": true,
	"php.configure": true, "php.extension": true, "php.fpm.global": true, "server.skeleton": true, "web.pages": true, "security.center": true, "security.compilers": true,
	"security.forkbomb": true, "security.isolation": true, "security.prockill": true, "security.smtp": true}

// NeedsHosting reports whether an agent operation is about accounts or a service that a server
// for the panel only does not have. The mail relay is Postfix alone, which it has.
func NeedsHosting(op string, payload map[string]any) bool {
	return accountOps[op] || op != "mail.relay" &&
		(strings.HasPrefix(op, "mail.") || strings.HasPrefix(op, "dns.") || strings.HasPrefix(op, "ftp.") || strings.HasPrefix(op, "calendar."))
}

// SettingEndpoint is ControlEndpoint for a server-wide setting. When the panel's server lacks the
// service, the first server that joined shows the setting and takes a change first; it is not
// swapped for another one while it is offline, or two servers would hold different settings. One that
// was replaced for good (api/node_replace.go) is left out.
func (s *Store) SettingEndpoint(op string, payload map[string]any, dst *string) error {
	if !NeedsHosting(op, payload) || !s.PanelOnly() {
		return s.ControlEndpoint(dst)
	}
	err := s.DB.QueryRow("SELECT endpoint FROM nodes WHERE is_local=0 AND status<>'joining' AND role<>'dns' AND replaced_by IS NULL ORDER BY id LIMIT 1").Scan(dst)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoHosting
	}
	return err
}

// NodeEndpoints lists the agents of every server for accounts that has joined, the panel's own first: for
// what must be done wherever a user may have left something (an open phpMyAdmin).
func (s *Store) NodeEndpoints() ([]string, error) {
	rows, err := s.DB.Query("SELECT endpoint FROM nodes WHERE status<>'joining' AND role<>'dns' AND replaced_by IS NULL ORDER BY is_local DESC,id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var endpoints []string
	for rows.Next() {
		var endpoint string
		if err := rows.Scan(&endpoint); err != nil {
			return nil, err
		}
		endpoints = append(endpoints, endpoint)
	}
	return endpoints, rows.Err()
}

// AccountEndpoint writes the agent endpoint of the server an account lives on into dst;
// account 0 (an administrator's view) means the panel's own server.
func (s *Store) AccountEndpoint(accountID int64, dst *string) error {
	if accountID == 0 {
		return s.ControlEndpoint(dst)
	}
	if err := s.DB.QueryRow("SELECT n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?", accountID).Scan(dst); err != nil {
		return fmt.Errorf("the account's server: %w", err)
	}
	return nil
}

// BackupNode is the SQL for the id of the server a backup's files are on, in a query that
// names backups b and joins accounts a (LEFT JOIN: a terminated account's backup has none):
// the server noted when the backup was made, else its account's, else the panel's own.
const BackupNode = "COALESCE(b.node_id,a.node_id,(SELECT id FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1))"

// ControlNodeID is the id of the panel's own node, the default place for a new account
// when the caller names none.
func (s *Store) ControlNodeID() (int64, error) {
	var id int64
	err := s.DB.QueryRow("SELECT id " + controlNode).Scan(&id)
	return id, err
}

// Setting returns the JSON-decoded value of key, or fallback when the key is missing
// or its value is not valid JSON.
func (s *Store) Setting(key string, fallback any) any {
	var raw []byte
	if err := s.DB.QueryRow("SELECT setting_value FROM settings WHERE setting_key = ?", key).Scan(&raw); err != nil {
		return fallback
	}
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return fallback
	}
	return value
}

// SetSetting stores value as JSON under key and replaces any earlier value.
func (s *Store) SetSetting(key string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = s.DB.Exec(`INSERT INTO settings(setting_key,setting_value) VALUES (?,?)
		ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)`, key, raw)
	return err
}

// PruneAudit deletes the audit entries older than days (0: none), at most 10000 a call, oldest
// first. The hash of the last one deleted is kept as audit.start in the same transaction: the
// check of the chain starts there (api verifyAudit), so a cut made here is not read as tampering.
func (s *Store) PruneAudit(days int) (int64, error) {
	if days <= 0 {
		return 0, nil
	}
	auditMu.Lock()
	defer auditMu.Unlock()
	tx, err := s.DB.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var last int64
	var hash string
	// The oldest 10000 by number: a bounded read, and entries are numbered in the order of their time.
	err = tx.QueryRow(`SELECT id,hash FROM (SELECT id,hash,created_at FROM audit_logs ORDER BY id LIMIT 10000) oldest
		WHERE created_at < UTC_TIMESTAMP(3) - INTERVAL ? DAY ORDER BY id DESC LIMIT 1`, days).Scan(&last, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`INSERT INTO settings(setting_key,setting_value) VALUES ('audit.start',JSON_QUOTE(?)) ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)`, hash); err != nil {
		return 0, err
	}
	res, err := tx.Exec("DELETE FROM audit_logs WHERE id<=?", last)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, tx.Commit()
}

// auditMu makes read-last-hash and insert one step. Without it two concurrent entries
// store the same prev_hash and the chain check reports tampering from there on.
var auditMu sync.Mutex

// Audit appends one entry to the audit log. The hash of each entry covers the hash of
// the entry before it, so the log is a chain that the audit verify endpoint can check.
// Reading the last hash and inserting the new entry run under auditMu. The setting audit.head
// keeps the newest hash outside the table, so entries cut off the end are noticed too.
func (s *Store) Audit(actorID int64, actorName, action, targetType, targetID string, metadata map[string]any) error {
	raw, _ := json.Marshal(metadata)
	auditMu.Lock()
	defer auditMu.Unlock()
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var previous, head string
	err = tx.QueryRow("SELECT hash FROM audit_logs ORDER BY id DESC LIMIT 1").Scan(&previous)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	err = tx.QueryRow("SELECT JSON_UNQUOTE(setting_value) FROM settings WHERE setting_key='audit.head'").Scan(&head)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if head != "" && head != previous {
		// An older otonod (a rolled-back update) wrote entries without moving the head: the head
		// is then still in the log. When it is gone, entries were cut off: chain from the head, so
		// that the gap stays visible.
		var kept int
		if err := tx.QueryRow("SELECT COUNT(*) FROM audit_logs WHERE hash=?", head).Scan(&kept); err != nil {
			return err
		}
		if kept == 0 {
			previous = head
		}
	}
	// The hash uses millisecond precision because created_at is DATETIME(3).
	created := time.Now().UTC()
	hash := security.AuditHash(previous, actorName, action, targetType, targetID, string(raw), created.Format("2006-01-02 15:04:05.000"))
	_, err = tx.Exec(`INSERT INTO audit_logs(actor_id,actor_name,action,target_type,target_id,metadata,prev_hash,hash,created_at)
		VALUES (?,?,?,?,?,?,?,?,?)`, nullInt(actorID), actorName, action, targetType, targetID, raw, previous, hash, created)
	if err == nil {
		_, err = tx.Exec(`INSERT INTO settings(setting_key,setting_value) VALUES ('audit.head',JSON_QUOTE(?)) ON DUPLICATE KEY UPDATE setting_value=VALUES(setting_value)`, hash)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err == nil {
		s.queueWebhooks(action, actorName, targetType, targetID, created)
	}
	return err
}

// RetryableJobs rebuild everything from the database by id and set their row's status
// again when they run, so running one twice is safe: the Jobs page may retry or cancel
// them, and a panel restart puts one cut off mid-run back in the queue (worker.Start).
// Other types may need a password, key or token that finish removed from the payload, or
// have their own guards; they are started again from their own page.
// DefaultDNSTTL is the TTL of records the panel creates and of records added without one
// (4 hours, the usual hosting default; also the column default since migration 067).
const DefaultDNSTTL = 14400

var RetryableJobs = map[string]bool{"site.apply": true, "dns.apply": true, "mail.domain": true, "mail.auth": true, "mail.senderips": true, "account.package": true, "account.convert": true, "account.rename": true, "account.dblock": true, "web.pages": true, "backup.upload": true}

// NameOfDatabaseUser is the account name, present or former, that a database user's name starts
// with; the agent drops only users named after the account it is told. The last case is the
// first 8 characters of a longer name, as cPanel names them (agent databaseUserOf).
func (s *Store) NameOfDatabaseUser(accountID int64, user string) string {
	var name string
	_ = s.DB.QueryRow(`SELECT username FROM (SELECT username FROM accounts WHERE id=? UNION SELECT username FROM account_former_names WHERE account_id=?) n
		WHERE ?=username OR LEFT(?,LENGTH(username)+1)=CONCAT(username,'_') OR LENGTH(username)>8 AND LEFT(?,9)=CONCAT(LEFT(username,8),'_')
		ORDER BY ?=username OR LEFT(?,LENGTH(username)+1)=CONCAT(username,'_') DESC,LENGTH(username) DESC LIMIT 1`, accountID, accountID, user, user, user, user, user).Scan(&name)
	return name
}

// AccountLimitsSQL selects the disk and the monthly bandwidth limit of account a with package p,
// in MB (0: unlimited). The account's own value wins over the package's.
const AccountLimitsSQL = "COALESCE(a.quota_override_mb,p.disk_mb),COALESCE(NULLIF(a.bandwidth_limit_mb,0),p.bandwidth_mb)"

// WebhookEvents are the audit actions sent to webhooks. Payloads name the event and its
// target only: audit metadata and job payloads can hold secrets and are never sent.
var WebhookEvents = []string{
	"account.provisioned", "account.suspend.applied", "account.unsuspend.applied", "account.terminate.applied",
	"account.package.change", "account.owner.change", "account.moved", "account.resources.failed",
	"package.create", "package.update", "security.prockill.killed", "webhook.test",
}

// isWebhookEvent reports whether action is on the WebhookEvents list.
func isWebhookEvent(action string) bool {
	for _, event := range WebhookEvents {
		if event == action {
			return true
		}
	}
	return false
}

// queueWebhooks adds one delivery per enabled webhook subscribed to action ("*" = all).
func (s *Store) queueWebhooks(action, actorName, targetType, targetID string, at time.Time) {
	if !isWebhookEvent(action) || action == "webhook.test" {
		return
	}
	body, _ := json.Marshal(map[string]any{
		"event": action, "occurredAt": at.Format(time.RFC3339Nano), "actor": actorName,
		"target": map[string]string{"type": targetType, "id": targetID},
	})
	_, _ = s.DB.Exec(`INSERT INTO webhook_deliveries(webhook_id,event,payload,next_attempt_at,created_at) SELECT id,?,?,UTC_TIMESTAMP(3),UTC_TIMESTAMP(3) FROM webhooks
		WHERE enabled=1 AND (JSON_CONTAINS(events, JSON_QUOTE(?)) OR JSON_CONTAINS(events, '"*"'))`, action, string(body), action)
}

// nullInt stores 0 as NULL: system actions have no actor.
func nullInt(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}

// IsDuplicate reports whether err is MariaDB's duplicate-key error (1062).
func IsDuplicate(err error) bool {
	var mysqlErr *mysql.MySQLError
	return errors.As(err, &mysqlErr) && mysqlErr.Number == 1062
}

// EffectiveFeatures: the account's feature list (own or its package's), minus globally disabled
// and unavailable features.
func (s *Store) EffectiveFeatures(accountID int64) (map[string]bool, error) {
	var listID int64
	if err := s.DB.QueryRow(`SELECT COALESCE(a.feature_list_id,p.feature_list_id,0) FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?`, accountID).Scan(&listID); err != nil {
		return nil, err
	}
	result := map[string]bool{}
	for _, feature := range FeatureCatalog {
		result[feature.Key] = FeatureDefault(feature.Key)
	}
	if listID > 0 {
		// A failed query is an error, not the defaults above: those have every available feature on.
		rows, err := s.DB.Query("SELECT feature_key,enabled FROM feature_items WHERE list_id=?", listID)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var key string
			var enabled int
			if err := rows.Scan(&key, &enabled); err != nil {
				return nil, err
			}
			result[key] = enabled != 0
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	disabled, err := s.DB.Query("SELECT feature_key FROM feature_items WHERE list_id IN (SELECT id FROM feature_lists WHERE global_disabled=1) AND enabled=1")
	if err != nil {
		return nil, err
	}
	defer disabled.Close()
	for disabled.Next() {
		var key string
		if err := disabled.Scan(&key); err != nil {
			return nil, err
		}
		result[key] = false
	}
	if err := disabled.Err(); err != nil {
		return nil, err
	}
	for key := range UnavailableFeatures {
		result[key] = false
	}
	// Shell access "disabled" removes the browser terminal, whatever the feature list says.
	var shellMode string
	if err := s.DB.QueryRow("SELECT shell_mode FROM accounts WHERE id=?", accountID).Scan(&shellMode); err != nil {
		return nil, err
	}
	if shellMode == "disabled" {
		result["browser_terminal"] = false
	}
	return result, nil
}

// PHPExtChoices reads site_php_settings.extensions: {"on": [...], "off": [...]}, the
// extensions a site turns on or off against the server's own setting, or the older plain
// list, whose names were all turned on.
func PHPExtChoices(raw string) (on, off []string) {
	on, off = []string{}, []string{}
	var c struct{ On, Off []string }
	if json.Unmarshal([]byte(raw), &c) == nil {
		return append(on, c.On...), append(off, c.Off...)
	}
	_ = json.Unmarshal([]byte(raw), &on)
	return on, off
}

// PHPExtChoicesJSON is the stored form of PHPExtChoices: "[]" for none, which
// QueuePHPSiteApply skips.
func PHPExtChoicesJSON(on, off []string) string {
	if len(on)+len(off) == 0 {
		return "[]"
	}
	raw, _ := json.Marshal(map[string][]string{"on": on, "off": off})
	return string(raw)
}

// QueuePHPSiteApply applies again the sites with account PHP selector choices (accountID 0: all),
// so a removed domain, a disabled feature or a package change reaches their PHP pools.
func (s *Store) QueuePHPSiteApply(accountID int64) {
	_, _ = s.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'site.apply','queued',CONCAT('{"siteId":',p.site_id,'}')
		FROM site_php_settings p JOIN sites s ON s.id=p.site_id WHERE (?=0 OR s.account_id=?) AND (p.settings<>'{}' OR p.extensions<>'[]')`, accountID, accountID)
}

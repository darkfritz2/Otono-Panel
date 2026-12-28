package api

// HTTP server: the route table, the authentication middleware, cookie sessions, API tokens
// and sign-in. One handler serves both the administrator port and the account port (sso.go).

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/geoip"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

//go:embed web/*
var webFS embed.FS

// Server holds what every handler needs: the database, the configuration, the agent client
// and the GeoIP database.
type Server struct {
	Store *store.Store
	Cfg   config.Config
	Agent agent.Client
	GeoIP *geoip.Manager
}

type contextKey string

const (
	userKey    contextKey = "user"
	sessionKey contextKey = "session"
	scopesKey  contextKey = "scopes"
)

// session is one cookie session. The database stores only a hash of the cookie's token.
type session struct {
	TokenHash string
	CSRF      string
	ExpiresAt time.Time
	User      store.User
}

// New builds the server and loads the stored password policy.
func New(s *store.Store, cfg config.Config) *Server {
	manager, _ := geoip.New(cfg.GeoIPPath)
	srv := &Server{Store: s, Cfg: cfg, Agent: agent.Client{}, GeoIP: manager}
	srv.applyPasswordPolicy()
	return srv
}

// Handler registers every route. The mux does no authentication: middleware does that for
// all /api/ paths. Roles are not checked here either; each handler checks its own.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("POST /api/auth/login", s.login)
	mux.HandleFunc("POST /api/auth/password-reset", s.passwordResetRequest)
	mux.HandleFunc("POST /api/auth/password-reset/confirm", s.passwordResetConfirm)
	mux.HandleFunc("GET /api/auth/sso", s.ssoLogin)
	mux.HandleFunc("POST /api/auth/logout", s.logout)
	mux.HandleFunc("POST /api/accounts/{id}/login", s.loginAsAccount)
	mux.HandleFunc("POST /api/server/terminal", s.serverTerminal)
	mux.HandleFunc("GET /api/server/root-terminal", s.rootTerminalSwitch)
	mux.HandleFunc("POST /api/server/root-terminal", s.rootTerminalSwitch)
	mux.HandleFunc("GET /api/server/terminal/ws", s.serverTerminalWS)
	mux.HandleFunc("GET /api/account/terminal/ws", s.accountTerminalWS)
	mux.HandleFunc("GET /api/accounts/shell", s.accountShellList)
	mux.HandleFunc("PUT /api/accounts/{id}/shell", s.accountShellSet)
	mux.HandleFunc("GET /api/me", s.me)
	mux.HandleFunc("GET /api/me/contact", s.myContact)
	mux.HandleFunc("GET /api/site-publisher/templates", s.sitePublisherTemplates)
	mux.HandleFunc("POST /api/sites/{id}/publish", s.sitePublish)
	mux.HandleFunc("GET /api/me/language", s.myLanguage)
	mux.HandleFunc("PUT /api/me/language", s.myLanguage)
	mux.HandleFunc("GET /api/me/design", s.myDesign)
	mux.HandleFunc("PUT /api/me/design", s.myDesign)
	mux.HandleFunc("GET /api/i18n", s.listLocales)
	mux.HandleFunc("GET /api/i18n/{code}", s.getLocale)
	mux.HandleFunc("PUT /api/me/contact", s.myContact)
	mux.HandleFunc("GET /api/dashboard", s.dashboard)
	mux.HandleFunc("GET /api/account/tokens", s.listAccountTokens)
	mux.HandleFunc("POST /api/account/tokens", s.createAccountToken)
	mux.HandleFunc("DELETE /api/account/tokens/{id}", s.revokeAccountToken)
	mux.HandleFunc("GET /api/account/users", s.listAccountUsers)
	mux.HandleFunc("POST /api/account/users", s.createAccountUser)
	mux.HandleFunc("PATCH /api/account/users/{id}", s.updateAccountUser)
	mux.HandleFunc("DELETE /api/account/users/{id}", s.deleteAccountUser)
	mux.HandleFunc("POST /api/account/users/{id}/link", s.accountUserLink)
	mux.HandleFunc("GET /api/auth/oidc/start", s.oidcStart)
	mux.HandleFunc("GET /api/auth/oidc/callback", s.oidcCallback)
	mux.HandleFunc("POST /api/auth/oidc/finish", s.oidcFinish)
	mux.HandleFunc("GET /api/settings/oidc", s.oidcSettings)
	mux.HandleFunc("PUT /api/settings/oidc", s.saveOIDCSettings)
	mux.HandleFunc("GET /api/me/identities", s.listIdentities)
	mux.HandleFunc("POST /api/me/identities", s.linkIdentity)
	mux.HandleFunc("DELETE /api/me/identities/{id}", s.unlinkIdentity)

	mux.HandleFunc("GET /api/accounts", s.listAccounts)
	mux.HandleFunc("POST /api/accounts", s.createAccount)
	mux.HandleFunc("PATCH /api/accounts/{id}", s.updateAccount)
	mux.HandleFunc("DELETE /api/accounts/{id}", s.deleteAccount)
	mux.HandleFunc("POST /api/accounts/{id}/action", s.accountAction)
	mux.HandleFunc("POST /api/accounts/bulk", s.bulkAccounts)
	mux.HandleFunc("GET /api/accounts/{id}/terminate-preview", s.terminatePreview)
	mux.HandleFunc("POST /api/accounts/{id}/isolation", s.accountIsolation)
	mux.HandleFunc("GET /api/accounts/{id}/outgoing-mail", s.accountOutgoingMail)
	mux.HandleFunc("POST /api/accounts/{id}/outgoing-mail", s.accountOutgoingMail)

	mux.HandleFunc("GET /api/packages", s.listPackages)
	mux.HandleFunc("POST /api/packages", s.createPackage)
	mux.HandleFunc("PATCH /api/packages/{id}", s.updatePackage)
	mux.HandleFunc("POST /api/packages/{id}/features", s.bindPackageFeatures)
	mux.HandleFunc("DELETE /api/packages/{id}", s.deletePackage)

	mux.HandleFunc("GET /api/nodes", s.listNodes)
	mux.HandleFunc("POST /api/nodes", s.createNode)
	mux.HandleFunc("PATCH /api/nodes/{id}", s.updateNode)
	mux.HandleFunc("DELETE /api/nodes/{id}", s.deleteNode)
	mux.HandleFunc("POST /api/nodes/{id}/test", s.testNode)
	mux.HandleFunc("GET /api/nodes/{id}/replace", s.nodeReplacement)
	mux.HandleFunc("POST /api/nodes/{id}/replace", s.replaceNode)
	mux.HandleFunc("POST /api/nodes/{id}/backup-key", s.giveBackupKey)
	mux.HandleFunc("PUT /api/nodes/{id}/new-accounts", s.setNodeAccounts)
	mux.HandleFunc("POST /api/nodes/{id}/enroll", s.enrollNode)
	mux.HandleFunc("POST /api/nodes/{id}/rotate", s.enrollNode)
	mux.HandleFunc("POST /api/nodes/{id}/renew", s.renewNode)
	mux.HandleFunc("POST /api/nodes/join-command", s.nodeJoinCommand)
	mux.HandleFunc("DELETE /api/nodes/planned-dns", s.forgetPlannedDNS)
	mux.HandleFunc("POST /api/nodes/{id}/hosting", s.hostAccountsHere)
	mux.HandleFunc("POST /api/nodes/{id}/webmail", s.installNodeWebmail)
	mux.HandleFunc("GET /api/nodes/settings", s.nodeSettings)
	mux.HandleFunc("POST /api/nodes/{id}/settings", s.sendNodeSettings)
	mux.HandleFunc("DELETE /api/nodes/{id}/settings", s.followNodeSetting)
	mux.HandleFunc("GET /api/setup", s.getSetup)
	mux.HandleFunc("POST /api/setup", s.startSetup)
	// A joining server has no panel user: its token is the guard (node_join.go).
	mux.HandleFunc("GET /join/join.sh", s.joinScriptFile)
	mux.HandleFunc("GET /join/bundle", s.joinBundle)
	mux.HandleFunc("POST /join/progress", s.joinProgress)
	mux.HandleFunc("POST /join/csr", s.joinCSR)
	mux.HandleFunc("GET /join/status", s.joinStatus)

	mux.HandleFunc("POST /api/files/upload", s.adminFileUpload)
	mux.HandleFunc("GET /api/files/download", s.adminFileDownload)
	mux.HandleFunc("GET /api/files/download-archive", s.adminFileDownloadArchive)
	mux.HandleFunc("GET /api/account/files", s.accountFileList)
	mux.HandleFunc("GET /api/account/files/read", s.accountFileRead)
	mux.HandleFunc("GET /api/account/files/download", s.accountFileDownload)
	mux.HandleFunc("GET /api/account/files/download-archive", s.accountFileDownloadArchive)
	mux.HandleFunc("POST /api/account/files/upload", s.accountFileUpload)
	mux.HandleFunc("POST /api/account/files/write", s.accountFileWrite)
	mux.HandleFunc("POST /api/account/files/mkdir", s.accountFileMkdir)
	mux.HandleFunc("POST /api/account/files/delete", s.accountFileDelete)
	mux.HandleFunc("POST /api/account/files/rename", s.accountFileRename)
	mux.HandleFunc("POST /api/account/files/copy", s.accountFileCopy)
	mux.HandleFunc("POST /api/account/files/chmod", s.accountFileChmod)
	mux.HandleFunc("POST /api/account/files/archive", s.accountFileArchive)
	mux.HandleFunc("POST /api/account/files/images", s.accountFileImages)
	mux.HandleFunc("POST /api/account/files/extract", s.accountFileExtract)
	mux.HandleFunc("GET /api/files/privacy", s.adminDirectoryPrivacy)
	mux.HandleFunc("POST /api/files/privacy", s.adminDirectoryPrivacy)
	mux.HandleFunc("DELETE /api/files/privacy", s.adminDirectoryPrivacy)
	mux.HandleFunc("GET /api/account/files/privacy", s.accountDirectoryPrivacy)
	mux.HandleFunc("POST /api/account/files/privacy", s.accountDirectoryPrivacy)
	mux.HandleFunc("DELETE /api/account/files/privacy", s.accountDirectoryPrivacy)
	mux.HandleFunc("GET /api/files/leech", s.adminLeech)
	mux.HandleFunc("PUT /api/files/leech", s.adminLeech)
	mux.HandleFunc("DELETE /api/files/leech", s.adminLeech)
	mux.HandleFunc("POST /api/files/leech/reenable", s.adminLeechReenable)
	mux.HandleFunc("GET /api/account/files/leech", s.accountLeech)
	mux.HandleFunc("PUT /api/account/files/leech", s.accountLeech)
	mux.HandleFunc("DELETE /api/account/files/leech", s.accountLeech)
	mux.HandleFunc("POST /api/account/files/leech/reenable", s.accountLeechReenable)
	mux.HandleFunc("GET /api/git", s.adminGit)
	mux.HandleFunc("POST /api/git", s.adminGit)
	mux.HandleFunc("DELETE /api/git/{id}", s.adminGit)
	mux.HandleFunc("POST /api/git/{id}/deploy", func(w http.ResponseWriter, r *http.Request) {
		if !requireAdmin(w, r) {
			return
		}
		s.deployGit(w, r, 0)
	})
	mux.HandleFunc("GET /api/account/git", s.accountGit)
	mux.HandleFunc("POST /api/account/git", s.accountGit)
	mux.HandleFunc("POST /api/account/git/{id}/deploy", s.accountGit)
	mux.HandleFunc("DELETE /api/account/git/{id}", s.accountGit)
	mux.HandleFunc("GET /api/stats", s.adminStats)
	mux.HandleFunc("GET /api/account/stats", s.accountStats)
	mux.HandleFunc("GET /api/account/cache", s.accountCache)
	mux.HandleFunc("PATCH /api/account/cache", s.accountCache)
	mux.HandleFunc("GET /api/accounts/{id}/cache", s.adminAccountCache)
	mux.HandleFunc("PATCH /api/accounts/{id}/cache", s.adminAccountCache)
	mux.HandleFunc("POST /api/account/cache/purge", s.accountCachePurge)
	mux.HandleFunc("POST /api/accounts/{id}/cache/purge", s.adminAccountCachePurge)
	mux.HandleFunc("GET /api/server/nginx", s.serverNginx)
	mux.HandleFunc("PUT /api/server/nginx", s.serverNginx)
	mux.HandleFunc("POST /api/server/nginx/cache/purge", s.serverNginxCachePurge)
	mux.HandleFunc("GET /api/account/lscache", s.accountLSCache)
	mux.HandleFunc("PATCH /api/account/lscache", s.accountLSCache)
	mux.HandleFunc("POST /api/account/lscache/purge", s.accountLSCachePurge)
	mux.HandleFunc("POST /api/account/lscache/plugin", s.accountLSCachePlugin)
	mux.HandleFunc("GET /api/account/redis", s.accountRedis)
	mux.HandleFunc("POST /api/account/redis", s.accountRedis)
	mux.HandleFunc("GET /api/server/redis", s.serverRedis)
	mux.HandleFunc("POST /api/server/redis/{action}", s.serverRedis)
	mux.HandleFunc("GET /api/server/lscache", s.serverLSCache)
	mux.HandleFunc("PATCH /api/server/lscache", s.serverLSCache)
	mux.HandleFunc("POST /api/server/lscache/purge", s.serverLSCachePurge)
	mux.HandleFunc("POST /api/server/lscache/plugin", s.serverLSCachePlugin)
	mux.HandleFunc("GET /api/server/lsadmin", s.lsadminStatus)
	mux.HandleFunc("PUT /api/server/lsadmin", s.lsadminToggle)
	mux.HandleFunc("PUT /api/server/lsadmin/password", s.lsadminPassword)
	mux.HandleFunc("POST /api/server/lsadmin/open", s.lsadminOpen)
	mux.HandleFunc("GET /api/cron", s.adminCron)
	mux.HandleFunc("POST /api/cron", s.adminCron)
	mux.HandleFunc("DELETE /api/cron/{index}", s.adminCron)
	mux.HandleFunc("GET /api/account/cron", s.accountCron)
	mux.HandleFunc("POST /api/account/cron", s.accountCron)
	mux.HandleFunc("DELETE /api/account/cron/{index}", s.accountCron)
	mux.HandleFunc("GET /api/ip-blocker", s.adminIPBlocks)
	mux.HandleFunc("POST /api/ip-blocker", s.adminIPBlocks)
	mux.HandleFunc("DELETE /api/ip-blocker/{id}", s.adminIPBlocks)
	mux.HandleFunc("GET /api/account/ip-blocker", s.accountIPBlocks)
	mux.HandleFunc("POST /api/account/ip-blocker", s.accountIPBlocks)
	mux.HandleFunc("DELETE /api/account/ip-blocker/{id}", s.accountIPBlocks)
	mux.HandleFunc("GET /api/files", s.fileList)
	mux.HandleFunc("GET /api/files/read", s.fileRead)
	mux.HandleFunc("POST /api/files/write", s.fileWrite)
	mux.HandleFunc("POST /api/files/mkdir", s.fileMkdir)
	mux.HandleFunc("POST /api/files/delete", s.fileDelete)
	mux.HandleFunc("POST /api/files/rename", s.fileRename)
	mux.HandleFunc("POST /api/files/copy", s.fileCopy)
	mux.HandleFunc("POST /api/files/chmod", s.fileChmod)
	mux.HandleFunc("POST /api/files/archive", s.fileArchive)
	mux.HandleFunc("POST /api/files/images", s.fileImages)
	mux.HandleFunc("POST /api/files/extract", s.fileExtract)
	mux.HandleFunc("GET /api/php/versions", s.listPHPVersions)
	mux.HandleFunc("GET /api/php/userini", s.phpUserINI)
	mux.HandleFunc("PATCH /api/php/userini", s.phpUserINI)
	mux.HandleFunc("GET /api/php/site-settings", s.phpSiteSettings)
	mux.HandleFunc("PUT /api/php/site-settings", s.phpSiteSettings)
	mux.HandleFunc("GET /api/disk-usage", s.diskUsage)
	mux.HandleFunc("GET /api/sites/{id}/log", s.siteLog)
	mux.HandleFunc("GET /api/sites/{id}/raw-logs", s.rawLogs)
	mux.HandleFunc("GET /api/sites/{id}/raw-logs/download", s.rawLogDownload)
	mux.HandleFunc("GET /api/sites/{id}/mime-types", s.siteMimeTypes)
	mux.HandleFunc("PUT /api/sites/{id}/mime-types", s.siteMimeTypes)
	mux.HandleFunc("GET /api/sites/{id}/compression", s.siteCompression)
	mux.HandleFunc("PUT /api/sites/{id}/compression", s.siteCompression)
	mux.HandleFunc("GET /api/sites/{id}/error-pages", s.siteErrorPages)
	mux.HandleFunc("GET /api/sites/{id}/error-pages/{code}", s.siteErrorPage)
	mux.HandleFunc("PUT /api/sites/{id}/error-pages/{code}", s.siteErrorPage)
	mux.HandleFunc("DELETE /api/sites/{id}/error-pages/{code}", s.siteErrorPage)
	mux.HandleFunc("POST /api/tools/dns", s.dnsLookup)
	mux.HandleFunc("POST /api/tools/traceroute", s.traceroute)
	mux.HandleFunc("GET /api/sites/{id}/htaccess/{kind}", s.siteHtaccess)
	mux.HandleFunc("PATCH /api/sites/{id}/htaccess/{kind}", s.siteHtaccess)
	mux.HandleFunc("GET /api/ssh/keys", s.sshKeys)
	mux.HandleFunc("POST /api/ssh/keys", s.sshKeys)
	mux.HandleFunc("DELETE /api/ssh/keys", s.sshKeys)
	mux.HandleFunc("GET /api/mail/catchall", s.mailCatchall)
	mux.HandleFunc("PUT /api/mail/catchall", s.mailCatchall)
	// docs/EMAIL_TOOLS.md
	mux.HandleFunc("GET /api/mail/domain-forwards", s.mailDomainForwards)
	mux.HandleFunc("PUT /api/mail/domains/{id}/forward", s.setMailDomainForward)
	mux.HandleFunc("POST /api/mail/import/{kind}", s.mailCSVImport)
	mux.HandleFunc("GET /api/mail/country-filter", s.mailCountryFilter)
	mux.HandleFunc("PUT /api/mail/country-filter", s.mailCountryFilter)
	mux.HandleFunc("GET /api/mail/mailboxes/{id}/repair", s.mailboxRepair)
	mux.HandleFunc("POST /api/mail/mailboxes/{id}/repair", s.mailboxRepair)
	mux.HandleFunc("GET /api/mail/mailboxes/{id}/calendars", s.mailboxCalendars)
	mux.HandleFunc("PUT /api/mail/mailboxes/{id}/calendars", s.shareCalendar)
	mux.HandleFunc("POST /api/mail/calendar-sharing", s.enableCalendarSharing)
	mux.HandleFunc("GET /api/mail/archives", s.listMailArchives)
	mux.HandleFunc("PUT /api/mail/domains/{id}/archive", s.setMailArchive)
	// Public mail client autoconfig (no session): reached via autoconfig./autodiscover.<domain>.
	mux.HandleFunc("GET /mail/config-v1.1.xml", s.mailAutoconfig)
	mux.HandleFunc("POST /autodiscover/autodiscover.xml", s.mailAutodiscover)
	mux.HandleFunc("PATCH /api/php/versions/{version}", s.updatePHPVersion)
	mux.HandleFunc("GET /api/php/stack", s.phpStack)
	mux.HandleFunc("POST /api/php/stack", s.phpStack)
	mux.HandleFunc("GET /api/php/extensions", s.listPHPExtensions)
	mux.HandleFunc("POST /api/php/extensions", s.setPHPExtension)
	mux.HandleFunc("GET /api/sites", s.listSites)
	mux.HandleFunc("GET /api/sites/engines", s.listSiteEngines)
	mux.HandleFunc("POST /api/sites", s.createSite)
	mux.HandleFunc("PATCH /api/sites/{id}", s.updateSite)
	mux.HandleFunc("DELETE /api/sites/{id}", s.deleteSite)

	mux.HandleFunc("GET /api/databases", s.listDatabases)
	mux.HandleFunc("POST /api/databases", s.createDatabase)
	mux.HandleFunc("DELETE /api/databases/{id}", s.deleteDatabase)
	mux.HandleFunc("POST /api/databases/{id}/password", s.databasePassword)
	mux.HandleFunc("PATCH /api/databases/{id}/remote", s.databaseRemote)
	mux.HandleFunc("GET /api/databases/users", s.listDatabaseUsers)
	mux.HandleFunc("POST /api/databases/users", s.createDatabaseUser)
	mux.HandleFunc("DELETE /api/databases/users/{name}", s.deleteDatabaseUser)
	mux.HandleFunc("POST /api/databases/users/{name}/password", s.databaseUserPassword)
	mux.HandleFunc("PUT /api/databases/grants", s.setDatabaseGrant)
	mux.HandleFunc("POST /api/databases/{id}/rename", s.renameDatabase)
	mux.HandleFunc("POST /api/databases/{id}/repair", s.repairDatabase)
	mux.HandleFunc("GET /api/databases/queries", s.databaseQueries)
	mux.HandleFunc("POST /api/databases/queries/stop", s.stopDatabaseQuery)
	mux.HandleFunc("GET /api/databases/stats", s.databaseStats)
	mux.HandleFunc("GET /api/databases/phpmyadmin", s.phpMyAdminInfo)
	mux.HandleFunc("POST /api/databases/phpmyadmin/sso", s.phpMyAdminSSO)
	mux.HandleFunc("GET /api/databases/remote-service", s.databaseRemoteService)
	mux.HandleFunc("PATCH /api/databases/remote-service", s.databaseRemoteService)

	mux.HandleFunc("GET /api/dns/template", s.getZoneTemplate)
	mux.HandleFunc("PUT /api/dns/template", s.saveZoneTemplate)
	mux.HandleFunc("DELETE /api/dns/template", s.resetZoneTemplate)
	mux.HandleFunc("POST /api/dns/template/preview", s.previewZoneTemplate)
	mux.HandleFunc("POST /api/dns/template/apply", s.applyZoneTemplate)
	mux.HandleFunc("GET /api/dns/ttl", s.listZoneTTLs)
	mux.HandleFunc("POST /api/dns/ttl", s.changeZoneTTLs)
	mux.HandleFunc("GET /api/dns/zones", s.listDNSZones)
	mux.HandleFunc("POST /api/dns/zones", s.createDNSZone)
	mux.HandleFunc("GET /api/dns/zones/{id}", s.getDNSZone)
	mux.HandleFunc("DELETE /api/dns/zones/{id}", s.deleteDNSZone)
	mux.HandleFunc("POST /api/dns/zones/{id}/records", s.addDNSRecord)
	mux.HandleFunc("DELETE /api/dns/records/{id}", s.deleteDNSRecord)
	mux.HandleFunc("PATCH /api/dns/records/{id}", s.updateDNSRecord)
	mux.HandleFunc("POST /api/dns/zones/{id}/dnssec", s.setDNSSEC)
	mux.HandleFunc("POST /api/dns/zones/{id}/ddns", s.enableDDNS)
	mux.HandleFunc("DELETE /api/dns/zones/{id}/ddns", s.disableDDNS)
	mux.HandleFunc("GET /api/dns/zones/{id}/export", s.exportDNSZone)
	mux.HandleFunc("POST /api/dns/zones/{id}/import", s.importDNSZone)
	mux.HandleFunc("GET /api/dns/zones/{id}/records", s.dnsZoneRecords)
	mux.HandleFunc("GET /api/account/overview", s.accountOverview)
	mux.HandleFunc("GET /api/activity", s.activity)
	mux.HandleFunc("GET /api/activity/{id}", s.activityJob)
	mux.HandleFunc("GET /api/account/features", s.accountFeatureList)
	mux.HandleFunc("GET /api/account/sites", s.accountSites)
	mux.HandleFunc("GET /api/account/databases", s.accountDatabases)
	mux.HandleFunc("GET /api/account/backups", s.accountBackups)
	mux.HandleFunc("POST /api/account/backups", s.accountCreateBackup)
	mux.HandleFunc("POST /api/account/backups/{id}/restore", s.accountRestoreBackup)
	mux.HandleFunc("GET /api/account/backups/{id}/browse", s.accountBrowseBackup)
	mux.HandleFunc("POST /api/account/password", s.accountPassword)
	mux.HandleFunc("GET /api/resellers", s.listResellers)
	mux.HandleFunc("POST /api/resellers", s.createReseller)
	mux.HandleFunc("PATCH /api/resellers/{id}", s.updateReseller)
	mux.HandleFunc("POST /api/resellers/{id}/ips", s.addResellerIP)
	mux.HandleFunc("DELETE /api/reseller-ips/{id}", s.deleteResellerIP)
	mux.HandleFunc("GET /api/reseller/overview", s.resellerOverview)
	mux.HandleFunc("GET /api/reseller/accounts", s.resellerAccounts)
	mux.HandleFunc("POST /api/reseller/accounts", s.createResellerAccount)
	mux.HandleFunc("GET /api/reseller/packages", s.resellerPackages)
	mux.HandleFunc("POST /api/reseller/packages", s.resellerPackageWrite)
	mux.HandleFunc("DELETE /api/reseller/packages/{id}", s.resellerPackageWrite)
	mux.HandleFunc("GET /api/security/password-policy", s.passwordPolicy)
	mux.HandleFunc("PATCH /api/security/password-policy", s.passwordPolicy)
	mux.HandleFunc("GET /api/security/password-policy/me", s.passwordPolicyMe)
	mux.HandleFunc("POST /api/accounts/{id}/force-password", s.forcePasswordChange)
	mux.HandleFunc("GET /api/server/security-advisor", s.securityAdvisor)
	mux.HandleFunc("GET /api/server/mariadb", s.mariadbTuning)
	mux.HandleFunc("PATCH /api/server/mariadb", s.mariadbTuning)
	mux.HandleFunc("GET /api/security/crs", s.wafCRS)
	mux.HandleFunc("GET /api/branding", s.branding)
	mux.HandleFunc("PATCH /api/branding", s.branding)
	mux.HandleFunc("GET /api/notifications/settings", s.notificationSettings)
	mux.HandleFunc("PATCH /api/notifications/settings", s.notificationSettings)
	mux.HandleFunc("POST /api/notifications/test", s.notificationTest)
	mux.HandleFunc("GET /api/server/software", s.serverSoftware)
	mux.HandleFunc("POST /api/server/software", s.serverSoftware)
	mux.HandleFunc("POST /api/security/crs", s.wafCRS)
	mux.HandleFunc("GET /api/server/waf", s.wafRules)
	mux.HandleFunc("POST /api/server/waf", s.wafRules)
	mux.HandleFunc("GET /api/server/waf/rules", s.wafRuleList)
	mux.HandleFunc("POST /api/server/waf/rules", s.wafRuleList)
	mux.HandleFunc("GET /api/reseller/nodes", s.resellerNodes)
	mux.HandleFunc("GET /api/server/web-pages", s.adminWebPageList)
	mux.HandleFunc("POST /api/server/web-pages/preview", s.adminWebPagePreview)
	mux.HandleFunc("PUT /api/server/web-pages/{kind}", s.adminWebPageSave)
	mux.HandleFunc("DELETE /api/server/web-pages/{kind}", s.adminWebPageReset)
	mux.HandleFunc("GET /api/reseller/web-pages", s.resellerWebPageList)
	mux.HandleFunc("POST /api/reseller/web-pages/preview", s.resellerWebPagePreview)
	mux.HandleFunc("PUT /api/reseller/web-pages/{kind}", s.resellerWebPageSave)
	mux.HandleFunc("DELETE /api/reseller/web-pages/{kind}", s.resellerWebPageReset)
	mux.HandleFunc("GET /api/files/webdisk", s.listWebdisk)
	mux.HandleFunc("POST /api/files/webdisk", s.createWebdisk)
	mux.HandleFunc("PATCH /api/files/webdisk/{id}", s.updateWebdisk)
	mux.HandleFunc("DELETE /api/files/webdisk/{id}", s.deleteWebdisk)
	mux.HandleFunc("GET /api/mail/lists", s.listMailingLists)
	mux.HandleFunc("POST /api/mail/lists", s.createMailingList)
	mux.HandleFunc("PATCH /api/mail/lists/{id}", s.updateMailingList)
	mux.HandleFunc("DELETE /api/mail/lists/{id}", s.deleteMailingList)
	mux.HandleFunc("GET /api/mail/lists/{id}/members", s.mailingListMembers)
	mux.HandleFunc("GET /api/mail/gpg/keys", s.gpgKeys)
	mux.HandleFunc("POST /api/mail/gpg/keys/import", s.gpgImport)
	mux.HandleFunc("POST /api/mail/gpg/keys/generate", s.gpgGenerate)
	mux.HandleFunc("GET /api/mail/gpg/keys/{fingerprint}/export", s.gpgExport)
	mux.HandleFunc("DELETE /api/mail/gpg/keys/{fingerprint}", s.gpgDelete)
	mux.HandleFunc("GET /api/mail/domains/{id}/routing", s.mailRouting)
	mux.HandleFunc("PUT /api/mail/domains/{id}/routing", s.mailRouting)
	mux.HandleFunc("GET /api/mail/mailboxes/{id}/cleanup", s.mailCleanup)
	mux.HandleFunc("POST /api/mail/mailboxes/{id}/cleanup", s.mailCleanup)
	mux.HandleFunc("GET /api/mail/forwarders", s.listForwarders)
	mux.HandleFunc("POST /api/mail/forwarders", s.createForwarder)
	mux.HandleFunc("DELETE /api/mail/forwarders/{id}", s.deleteForwarder)
	mux.HandleFunc("GET /api/mail/autoresponders", s.listAutoresponders)
	mux.HandleFunc("POST /api/mail/autoresponders", s.saveAutoresponder)
	mux.HandleFunc("GET /api/mail/filters", s.listFilters)
	mux.HandleFunc("POST /api/mail/filters", s.createFilter)
	mux.HandleFunc("DELETE /api/mail/filters/{id}", s.deleteFilter)
	mux.HandleFunc("GET /api/mail/security", s.getMailSecurity)
	mux.HandleFunc("PATCH /api/mail/security", s.saveMailSecurity)
	mux.HandleFunc("GET /api/mail/smtp-checks", s.mailSMTPChecks)
	mux.HandleFunc("GET /api/mail/relay", s.mailRelay)
	mux.HandleFunc("PUT /api/mail/relay", s.mailRelay)
	mux.HandleFunc("PUT /api/mail/smtp-checks", s.mailSMTPChecks)
	mux.HandleFunc("GET /api/mail/scanners", s.mailScanners)
	mux.HandleFunc("GET /api/server/webstack", s.serverWebStack)
	mux.HandleFunc("POST /api/server/webstack", s.serverWebStack)
	mux.HandleFunc("GET /api/server/webstacks", s.serverWebStacks)
	mux.HandleFunc("POST /api/server/webstacks", s.serverWebStacks)
	mux.HandleFunc("GET /api/server/litespeed", s.serverLiteSpeed)
	mux.HandleFunc("POST /api/server/litespeed", s.serverLiteSpeed)
	mux.HandleFunc("POST /api/mail/scanners", s.mailScanners)
	mux.HandleFunc("GET /api/mail/mailscanner", s.mailScannerEngine)
	mux.HandleFunc("POST /api/mail/mailscanner", s.mailScannerEngine)
	mux.HandleFunc("GET /api/mailfilter/config", s.mailFilterConfig)
	mux.HandleFunc("PUT /api/mailfilter/config", s.mailFilterConfig)
	mux.HandleFunc("GET /api/mailfilter/domains", s.mailFilterDomains)
	mux.HandleFunc("PUT /api/mailfilter/domains/{domain}", s.mailFilterDomainSet)
	mux.HandleFunc("GET /api/mailfilter/log", s.mailFilterLog)
	mux.HandleFunc("GET /api/mailfilter/quarantine", s.mailFilterQuarantine)
	mux.HandleFunc("GET /api/mailfilter/quarantine/{id}", s.mailFilterMessage)
	mux.HandleFunc("POST /api/mailfilter/quarantine/{id}/{action}", s.mailFilterMessageAction)
	mux.HandleFunc("POST /api/mailfilter/digest", s.mailFilterDigest)
	mux.HandleFunc("GET /api/mailfilter/bans", s.mailFilterBans)
	mux.HandleFunc("POST /api/mailfilter/bans/unban", s.mailFilterUnban)
	mux.HandleFunc("GET /api/mailfilter/stats", s.mailFilterStats)
	mux.HandleFunc("GET /api/mailfilter/doctor", s.mailFilterDoctor)
	mux.HandleFunc("POST /api/mailfilter/doctor/fix", s.mailFilterDoctor)
	mux.HandleFunc("GET /api/mailfilter/conftest", s.mailFilterConfTest)
	mux.HandleFunc("POST /api/mailfilter/simulate", s.mailFilterSimulate)
	mux.HandleFunc("GET /api/mailfilter/delivery", s.mailFilterDelivery)
	mux.HandleFunc("GET /api/mailfilter/dnsaudit", s.mailFilterDNSAudit)
	mux.HandleFunc("POST /api/mailfilter/dnsaudit/repair", s.mailFilterDNSRepair)
	mux.HandleFunc("GET /api/mailfilter/archive/{id}", s.mailFilterArchive)
	mux.HandleFunc("POST /api/mailfilter/archive/{id}/deliver", s.mailFilterArchiveDeliver)
	mux.HandleFunc("POST /api/mailfilter/analyse", s.mailFilterAnalyse)
	mux.HandleFunc("GET /api/mailfilter/archive/search", s.mailFilterArchiveSearch)
	mux.HandleFunc("GET /api/mailfilter/monitors", s.mailFilterMonitors)
	mux.HandleFunc("POST /api/mailfilter/monitors", s.mailFilterMonitors)
	mux.HandleFunc("DELETE /api/mailfilter/monitors/{id}", s.mailFilterMonitors)
	mux.HandleFunc("GET /api/mailfilter/monitors/{id}/{op}", s.mailFilterMonitors)
	mux.HandleFunc("POST /api/mailfilter/monitors/{id}/{op}", s.mailFilterMonitors)
	mux.HandleFunc("POST /api/mailfilter/lookup", s.mailFilterLookup)
	mux.HandleFunc("GET /api/mailfilter/snapshots", s.mailFilterSnapshots)
	mux.HandleFunc("POST /api/mailfilter/snapshots", s.mailFilterSnapshots)
	mux.HandleFunc("POST /api/mailfilter/snapshots/{op}", s.mailFilterSnapshots)
	mux.HandleFunc("GET /api/mailfilter/snapshots/{id}/export", s.mailFilterSnapshots)
	mux.HandleFunc("DELETE /api/mailfilter/snapshots/{id}", s.mailFilterSnapshots)
	mux.HandleFunc("GET /api/mailfilter/diag", s.mailFilterDiag)
	mux.HandleFunc("POST /api/mailfilter/diag", s.mailFilterDiag)
	mux.HandleFunc("GET /api/mailfilter/diag/{token}", s.mailFilterDiag)
	mux.HandleFunc("POST /api/mailfilter/testsend", s.mailFilterTestSend)
	mux.HandleFunc("GET /api/mailfilter/testsend/{tag}", s.mailFilterTestSend)
	mux.HandleFunc("GET /api/mailfilter/sarules", s.mailFilterSARules)
	mux.HandleFunc("PUT /api/mailfilter/sarules", s.mailFilterSARules)
	mux.HandleFunc("POST /api/mailfilter/sarules/restore", s.mailFilterSARules)
	mux.HandleFunc("GET /api/server/services", s.adminServices)
	mux.HandleFunc("POST /api/server/services", s.adminServices)
	mux.HandleFunc("GET /api/server/processes", s.adminProcesses)
	mux.HandleFunc("GET /api/server/logs", s.serverLogs)
	mux.HandleFunc("POST /api/server/processes", s.adminProcesses)
	mux.HandleFunc("GET /api/server/network", s.adminNetwork)
	mux.HandleFunc("PATCH /api/server/network", s.adminNetwork)
	mux.HandleFunc("POST /api/server/dns-public", s.openDNS)
	mux.HandleFunc("POST /api/server/bandwidth", s.recountUsage)
	mux.HandleFunc("GET /api/server/dns-clusters", s.adminDNSClusters)
	mux.HandleFunc("POST /api/server/dns-clusters", s.adminDNSClusters)
	mux.HandleFunc("DELETE /api/server/dns-clusters/{id}", s.adminDNSClusters)
	mux.HandleFunc("POST /api/server/dns-clusters/{id}/test", s.testDNSCluster)
	mux.HandleFunc("GET /api/server/bandwidth", s.adminBandwidth)
	mux.HandleFunc("PATCH /api/server/bandwidth/{id}", s.setBandwidthLimit)
	mux.HandleFunc("GET /api/domains", s.adminDomains)
	mux.HandleFunc("POST /api/domains", s.adminDomains)
	mux.HandleFunc("DELETE /api/domains/{id}", s.adminDomains)
	mux.HandleFunc("POST /api/account/terminal", s.accountTerminal)
	mux.HandleFunc("POST /api/server/email-all", s.emailAllUsers)
	mux.HandleFunc("GET /api/account/domains", s.accountDomains)
	mux.HandleFunc("POST /api/account/domains", s.accountDomains)
	mux.HandleFunc("DELETE /api/account/domains/{id}", s.accountDomains)
	mux.HandleFunc("GET /api/apps", s.adminApps)
	mux.HandleFunc("POST /api/apps", s.adminApps)
	mux.HandleFunc("PUT /api/apps/{id}/domain", s.adminApps)
	mux.HandleFunc("PUT /api/account/apps/{id}/domain", s.accountApps)
	mux.HandleFunc("POST /api/apps/{id}/action", func(w http.ResponseWriter, r *http.Request) {
		// accountID 0 skips the owner check, so only an administrator may call it.
		if !requireAdmin(w, r) {
			return
		}
		s.appAction(w, r, 0)
	})
	mux.HandleFunc("POST /api/wordpress", s.adminApps)
	mux.HandleFunc("GET /api/account/apps", s.accountApps)
	mux.HandleFunc("POST /api/account/apps", s.accountApps)
	mux.HandleFunc("POST /api/account/apps/{id}/action", s.accountApps)
	mux.HandleFunc("POST /api/account/wordpress", s.accountApps)
	// Catalog, WordPress tools and modules: account users act on their own account,
	// admins pass ?accountId= (the same handlers).
	for _, prefix := range []string{"/api/account", "/api/admin"} {
		mux.HandleFunc("GET "+prefix+"/containers", s.listContainers)
		mux.HandleFunc("POST "+prefix+"/containers", s.saveContainer)
		mux.HandleFunc("PUT "+prefix+"/containers/{id}", s.saveContainer)
		mux.HandleFunc("DELETE "+prefix+"/containers/{id}", s.deleteContainer)
		mux.HandleFunc("POST "+prefix+"/containers/{id}/action", s.containerAction)
		mux.HandleFunc("GET "+prefix+"/containers/{id}/logs", s.containerLogs)
		mux.HandleFunc("GET "+prefix+"/containers/{id}/usage", s.containerUsage)
		mux.HandleFunc("POST "+prefix+"/containers/compose", s.importCompose)
		mux.HandleFunc("POST "+prefix+"/containers/registries", s.saveRegistryLogin)
		mux.HandleFunc("DELETE "+prefix+"/containers/registries/{id}", s.deleteRegistryLogin)
		mux.HandleFunc("GET "+prefix+"/catalog", s.appCatalog)
		mux.HandleFunc("POST "+prefix+"/catalog/{key}", s.installCatalogApp)
		mux.HandleFunc("GET "+prefix+"/apps/{id}/wordpress", s.wordpressStatus)
		mux.HandleFunc("POST "+prefix+"/apps/{id}/wordpress/update", s.wordpressUpdate)
		mux.HandleFunc("POST "+prefix+"/apps/{id}/wordpress/staging", s.wordpressStaging)
		mux.HandleFunc("GET "+prefix+"/wordpress/sites", s.wordpressSites)
		mux.HandleFunc("POST "+prefix+"/wordpress/sites", s.wordpressSites)
		mux.HandleFunc("POST "+prefix+"/wordpress/scan", s.scanWordPress)
		mux.HandleFunc("GET "+prefix+"/wordpress/search", s.searchWordPressDirectory)
		mux.HandleFunc("GET "+prefix+"/wordpress/sites/{id}", s.wordpressSite)
		mux.HandleFunc("DELETE "+prefix+"/wordpress/sites/{id}", s.wordpressSite)
		mux.HandleFunc("POST "+prefix+"/wordpress/sites/{id}/action", s.wordpressAction)
		mux.HandleFunc("POST "+prefix+"/wordpress/sites/{id}/login", s.wordpressLogin)
		mux.HandleFunc("POST "+prefix+"/wordpress/sites/{id}/extensions", s.wordpressExtension)
		mux.HandleFunc("POST "+prefix+"/wordpress/sites/{id}/clone", s.wordpressClone)
		mux.HandleFunc("POST "+prefix+"/wordpress/sites/{id}/push", s.wordpressPush)
		mux.HandleFunc("GET "+prefix+"/software/{kind}", s.softwareModules)
		mux.HandleFunc("POST "+prefix+"/software/{kind}", s.softwareModules)
	}
	mux.HandleFunc("GET /api/server/containers", s.adminContainers)
	mux.HandleFunc("PUT /api/server/containers", s.adminContainers)
	mux.HandleFunc("POST /api/server/containers", s.adminContainers)
	mux.HandleFunc("PUT /api/admin/catalog", s.appCatalog)
	mux.HandleFunc("GET /api/admin/wordpress/tools", s.wordpressTools)
	mux.HandleFunc("POST /api/admin/wordpress/tools", s.wordpressTools)
	mux.HandleFunc("GET /api/accounts/{id}/waf", s.adminWAF)
	mux.HandleFunc("PATCH /api/accounts/{id}/waf", s.adminWAF)
	mux.HandleFunc("GET /api/security/malware", s.adminMalware)
	mux.HandleFunc("POST /api/security/malware", s.adminMalware)
	mux.HandleFunc("GET /api/security/imunify", s.imunifyCard) // imunify.go
	mux.HandleFunc("PUT /api/security/imunify/settings", s.imunifySettings)
	mux.HandleFunc("POST /api/security/imunify/{action}", s.imunifyAction)
	mux.HandleFunc("POST /api/account/imunify/open", s.accountImunifyOpen)
	mux.HandleFunc("GET /api/security/malware/overview", s.malwareOverview) // malware.go
	mux.HandleFunc("PUT /api/security/malware/settings", s.malwareSettings)
	mux.HandleFunc("POST /api/security/malware/scan", s.malwareScanStart)
	mux.HandleFunc("POST /api/security/malware/signatures/{action}", s.malwareSignatures)
	mux.HandleFunc("GET /api/security/malware/clamav", s.malwareClamAV) // malware_clamav.go
	mux.HandleFunc("POST /api/security/malware/clamav", s.malwareClamAV)
	mux.HandleFunc("GET /api/security/malware/{list}", s.malwareLists)
	mux.HandleFunc("GET /api/security/malware/findings/{id}/code", s.malwareFindingCode)
	mux.HandleFunc("POST /api/security/malware/findings/{id}/{action}", s.malwareFindingAction)
	mux.HandleFunc("POST /api/security/malware/quarantine/{id}/restore", s.malwareQuarantineItem)
	mux.HandleFunc("DELETE /api/security/malware/quarantine/{id}", s.malwareQuarantineItem)
	mux.HandleFunc("DELETE /api/security/malware/ignores/{id}", s.malwareIgnoreDelete)
	mux.HandleFunc("GET /api/account/waf", s.accountWAF)
	mux.HandleFunc("PATCH /api/account/waf", s.accountWAF)
	mux.HandleFunc("GET /api/account/malware", s.accountMalware)
	mux.HandleFunc("POST /api/account/malware", s.accountMalware)
	mux.HandleFunc("POST /api/account/malware/findings/{id}/quarantine", s.accountMalwareQuarantine)
	mux.HandleFunc("POST /api/account/malware/quarantine/{id}/restore", s.accountMalwareRestore)
	mux.HandleFunc("GET /api/mail/queue", s.mailQueue)
	mux.HandleFunc("POST /api/mail/queue", s.mailQueue)
	mux.HandleFunc("GET /api/mail/tracking", s.mailTracking)
	mux.HandleFunc("GET /api/account/mail/tracking", s.accountMailTracking)
	mux.HandleFunc("GET /api/mail/domains", s.listMailDomains)
	mux.HandleFunc("POST /api/mail/domains", s.createMailDomain)
	mux.HandleFunc("GET /api/mail/mailboxes", s.listMailboxes)
	mux.HandleFunc("POST /api/mail/mailboxes", s.createMailbox)
	mux.HandleFunc("DELETE /api/mail/mailboxes/{id}", s.deleteMailbox)
	mux.HandleFunc("PATCH /api/mail/mailboxes/{id}", s.updateMailboxQuota)
	mux.HandleFunc("POST /api/mail/mailboxes/{id}/password", s.changeMailboxPassword)
	mux.HandleFunc("POST /api/mail/mailboxes/{id}/webmail", s.mailboxWebmail)
	mux.HandleFunc("GET /api/mail/mailboxes/{id}/import", s.mailImport)
	mux.HandleFunc("POST /api/mail/mailboxes/{id}/import", s.mailImport)
	mux.HandleFunc("GET /api/mail/domains/{id}/dmarc", s.mailDMARC)
	mux.HandleFunc("POST /api/mail/domains/{id}/dmarc", s.mailDMARC)
	mux.HandleFunc("GET /api/account/log-retention", s.accountLogDays)
	mux.HandleFunc("PUT /api/account/log-retention", s.accountLogDays)
	mux.HandleFunc("GET /api/mail/tls", s.getMailTLS)
	mux.HandleFunc("POST /api/mail/tls/hostname", s.issueMailHostnameCert)
	mux.HandleFunc("GET /api/ftp", s.listFTP)
	mux.HandleFunc("POST /api/ftp", s.createFTP)
	mux.HandleFunc("DELETE /api/ftp/{id}", s.deleteFTP)
	mux.HandleFunc("GET /api/ftp/settings", s.getFTPSettings)
	mux.HandleFunc("PATCH /api/ftp/settings", s.saveFTPSettings)
	mux.HandleFunc("GET /api/ssl/autossl", s.getAutoSSL)
	mux.HandleFunc("PATCH /api/ssl/autossl", s.saveAutoSSL)
	mux.HandleFunc("POST /api/ssl/autossl/run", s.runAutoSSL)
	mux.HandleFunc("POST /api/ssl/dns-prepare", s.prepareACMEDNS)
	mux.HandleFunc("GET /api/ssl/authorities", s.listACMEAuthorities)
	mux.HandleFunc("POST /api/ssl/authorities", s.saveACMEAuthority)
	mux.HandleFunc("PATCH /api/ssl/authorities/{id}", s.saveACMEAuthority)
	mux.HandleFunc("DELETE /api/ssl/authorities/{id}", s.deleteACMEAuthority)
	mux.HandleFunc("GET /api/certificates/requests", s.listCertificateRequests)
	mux.HandleFunc("POST /api/certificates/requests", s.createCertificateRequest)
	mux.HandleFunc("POST /api/certificates/requests/{id}/install", s.installRequestedCertificate)
	mux.HandleFunc("DELETE /api/certificates/requests/{id}", s.deleteCertificateRequest)
	mux.HandleFunc("GET /api/certificates", s.listCertificates)
	mux.HandleFunc("POST /api/certificates/issue", s.issueCertificate)
	mux.HandleFunc("POST /api/certificates/import", s.importCertificate)
	mux.HandleFunc("GET /api/backup-destinations", s.listBackupDestinations)
	mux.HandleFunc("POST /api/backup-destinations", s.saveBackupDestination)
	mux.HandleFunc("DELETE /api/backup-destinations/{id}", s.deleteBackupDestination)
	mux.HandleFunc("POST /api/backup-destinations/{id}/test", s.testBackupDestination)
	mux.HandleFunc("POST /api/backup-destinations/ssh-key", s.backupSSHKey)
	mux.HandleFunc("PATCH /api/backup-destinations/{id}", s.switchBackupDestination)
	mux.HandleFunc("GET /api/backup-destinations/{id}/backups", s.remoteBackups)
	mux.HandleFunc("POST /api/backup-destinations/{id}/restore-accounts", s.restoreRemoteAccounts)
	mux.HandleFunc("POST /api/backup-destinations/{id}/restore-panel", s.restoreRemotePanel)
	mux.HandleFunc("GET /api/server/panel-restore", s.panelRestore)
	mux.HandleFunc("POST /api/server/panel-restore", s.panelRestore)
	mux.HandleFunc("GET /api/backups/settings", s.getBackupSettings)
	mux.HandleFunc("PATCH /api/backups/settings", s.saveBackupSettings)
	mux.HandleFunc("PUT /api/accounts/{id}/backup-enabled", s.accountBackupSwitch)
	mux.HandleFunc("POST /api/backups/run", s.runBackupSchedule)
	mux.HandleFunc("POST /api/backups/retention/run", s.runBackupRetention)
	mux.HandleFunc("GET /api/backups", s.listBackups)
	mux.HandleFunc("POST /api/backups", s.createBackup)
	mux.HandleFunc("POST /api/backups/{id}/restore", s.restoreBackup)
	mux.HandleFunc("POST /api/backups/{id}/restore-account", s.restoreAccount)
	mux.HandleFunc("POST /api/backups/{id}/archive", s.archiveBackup)
	mux.HandleFunc("PUT /api/backups/{id}/pin", s.pinBackup)
	mux.HandleFunc("GET /api/backups/{id}/download", s.adminBackupDownload)
	mux.HandleFunc("GET /api/account/backups/{id}/download", s.accountBackupDownload)
	mux.HandleFunc("GET /api/jobs", s.listJobs)
	mux.HandleFunc("POST /api/jobs/{id}/retry", s.retryJob)
	mux.HandleFunc("POST /api/jobs/{id}/cancel", s.cancelJob)
	mux.HandleFunc("GET /api/audit", s.listAudit)
	mux.HandleFunc("GET /api/audit/verify", s.verifyAudit)
	mux.HandleFunc("GET /api/migrations", s.listMigrations)
	mux.HandleFunc("POST /api/migrations/transfer", s.createMigrationTransfer)
	mux.HandleFunc("POST /api/migrations/accounts", s.migrationAccounts)
	mux.HandleFunc("POST /api/migrations/batch", s.createMigrationBatch)
	mux.HandleFunc("POST /api/migrations/cancel", s.cancelMigrations)
	mux.HandleFunc("POST /api/migrations/restore", s.createMigrationRestore)
	mux.HandleFunc("POST /api/migrations/{id}/continue", s.continueRestore)
	mux.HandleFunc("POST /api/migrations/inspect", s.migrationInspect)
	mux.HandleFunc("POST /api/migrations/upload", s.uploadMigrationArchive)
	mux.HandleFunc("GET /api/migrations/archives", s.listMigrationArchives)
	mux.HandleFunc("GET /api/firewall", s.firewallStatus)
	mux.HandleFunc("POST /api/firewall/action", s.firewallAction)
	mux.HandleFunc("GET /api/firewall/csf", s.firewallCSF)
	mux.HandleFunc("POST /api/firewall/csf", s.firewallCSF)
	mux.HandleFunc("GET /api/firewall/csf/ui/{key}/{path...}", s.firewallCSFUI)
	mux.HandleFunc("POST /api/firewall/csf/ui/{key}/{path...}", s.firewallCSFUI)
	mux.HandleFunc("GET /api/firewall/fail2ban", s.firewallFail2ban)
	mux.HandleFunc("POST /api/firewall/fail2ban", s.firewallFail2ban)
	mux.HandleFunc("GET /api/2fa", s.twoFactorStatus)
	mux.HandleFunc("POST /api/2fa/setup", s.twoFactorSetup)
	mux.HandleFunc("POST /api/2fa/enable", s.twoFactorEnable)
	mux.HandleFunc("POST /api/2fa/disable", s.twoFactorDisable)
	mux.HandleFunc("GET /api/metrics", s.listMetrics)
	mux.HandleFunc("GET /api/metrics/latest", s.latestMetrics)
	mux.HandleFunc("GET /api/metrics/series", s.metricSeries)
	mux.HandleFunc("GET /api/server/problems", s.serverProblems)
	mux.HandleFunc("GET /api/monitoring/settings", s.monitoringSettings)
	mux.HandleFunc("PATCH /api/monitoring/settings", s.monitoringSettings)
	mux.HandleFunc("GET /api/monitoring/monitor", s.monitorOverview)
	mux.HandleFunc("POST /api/monitoring/monitor/refresh", s.monitorRefresh)
	mux.HandleFunc("GET /api/monitoring/monitor/disk", s.monitorDisk)
	mux.HandleFunc("POST /api/monitoring/monitor/action", s.monitorActionHTTP)
	mux.HandleFunc("POST /api/monitoring/approvals/{id}", s.monitorApproval)
	mux.HandleFunc("POST /api/monitoring/rules", s.monitorRule)
	mux.HandleFunc("GET /api/monitoring/trace", s.traceList)
	mux.HandleFunc("POST /api/monitoring/trace", s.traceSet)
	mux.HandleFunc("GET /api/monitoring/trace/status", s.traceStatus)
	mux.HandleFunc("POST /api/monitoring/trace/install", s.traceInstall)
	mux.HandleFunc("GET /api/monitoring/trace/samples/{id}", s.traceSample)
	mux.HandleFunc("GET /api/monitoring/trace/{id}", s.traceSite)
	mux.HandleFunc("POST /api/monitoring/collect", s.collectMetrics)
	mux.HandleFunc("POST /api/monitoring/test-alert", s.testMonitoringAlert)
	mux.HandleFunc("GET /api/account/metrics", s.accountMetrics)
	mux.HandleFunc("POST /api/whmcs", s.whmcs)
	mux.HandleFunc("GET /api/geoip/status", s.geoipStatus)
	mux.HandleFunc("POST /api/geoip/update", s.updateGeoIP)
	mux.HandleFunc("GET /api/geoip/lookup", s.geoipLookup)
	mux.HandleFunc("GET /api/geoip/overrides", s.listGeoIPOverrides)
	mux.HandleFunc("POST /api/geoip/overrides", s.addGeoIPOverride)
	mux.HandleFunc("DELETE /api/geoip/overrides/{id}", s.deleteGeoIPOverride)
	mux.HandleFunc("GET /api/security/center", s.securityCenter)
	mux.HandleFunc("POST /api/security/center/{area}", s.securityCenterAction)
	mux.HandleFunc("GET /api/security/detections", s.detections) // detections.go
	mux.HandleFunc("POST /api/security/detections/run", s.detectionRun)
	mux.HandleFunc("PUT /api/security/detections/settings", s.detectionSettings)
	mux.HandleFunc("GET /api/security/detections/{id}", s.detectionEvents)
	mux.HandleFunc("POST /api/security/detections/{id}/status", s.detectionStatus)
	mux.HandleFunc("POST /api/security/detections/{id}/action", s.detectionAction)
	mux.HandleFunc("GET /api/security/isolation", s.securityIsolation)
	mux.HandleFunc("POST /api/security/isolation", s.securityIsolation)
	mux.HandleFunc("GET /api/security/host-access", s.hostAccess)
	mux.HandleFunc("GET /api/settings/admin-addresses", s.adminAddresses)
	mux.HandleFunc("PUT /api/settings/admin-addresses", s.adminAddresses)
	mux.HandleFunc("PUT /api/security/host-access", s.hostAccess)
	mux.HandleFunc("GET /api/accounts/{id}/resources", s.accountResourceUsage)
	mux.HandleFunc("GET /api/account/resources", s.myResourceUsage)
	mux.HandleFunc("GET /api/server/resource-usage", s.serverResourceUsage)
	mux.HandleFunc("GET /api/isolation/accounts", s.isolationAccounts)
	mux.HandleFunc("PUT /api/isolation/defaults", s.saveLimitDefaults)
	mux.HandleFunc("PUT /api/accounts/{id}/limits", s.saveAccountLimits)
	mux.HandleFunc("GET /api/webhooks", s.listWebhooks)
	mux.HandleFunc("POST /api/webhooks", s.createWebhook)
	mux.HandleFunc("PATCH /api/webhooks/{id}", s.updateWebhook)
	mux.HandleFunc("DELETE /api/webhooks/{id}", s.deleteWebhook)
	mux.HandleFunc("POST /api/webhooks/{id}/secret", s.rotateWebhookSecret)
	mux.HandleFunc("POST /api/webhooks/{id}/test", s.testWebhook)
	mux.HandleFunc("GET /api/webhooks/{id}/deliveries", s.webhookDeliveries)
	mux.HandleFunc("PATCH /api/accounts/{id}/owner", s.changeAccountOwner)
	mux.HandleFunc("POST /api/accounts/{id}/move", s.moveAccount)
	mux.HandleFunc("GET /api/accounts/{id}/transfer", s.accountTransfer)
	mux.HandleFunc("POST /api/accounts/{id}/transfer", s.startAccountTransfer)
	mux.HandleFunc("DELETE /api/accounts/{id}/transfer", s.deleteOldCopy)
	mux.HandleFunc("POST /api/accounts/{id}/rename", s.renameAccount)
	mux.HandleFunc("POST /api/accounts/{id}/main-domain", s.setMainDomain)
	mux.HandleFunc("GET /api/accounts/{id}/convert-addon", s.convertAddonInfo)
	mux.HandleFunc("POST /api/accounts/{id}/convert-addon", s.convertAddon)
	mux.HandleFunc("GET /api/server/skeleton", s.serverSkeleton)
	mux.HandleFunc("POST /api/server/skeleton", s.serverSkeleton)
	mux.HandleFunc("GET /api/server/database-servers", s.databaseServers)
	mux.HandleFunc("POST /api/server/database-servers", s.databaseServers)
	mux.HandleFunc("PUT /api/server/database-servers/default", s.defaultDatabaseServer)
	mux.HandleFunc("PATCH /api/server/database-servers/{id}", s.databaseServer)
	mux.HandleFunc("DELETE /api/server/database-servers/{id}", s.databaseServer)
	mux.HandleFunc("POST /api/server/database-servers/{id}/test", s.testDatabaseServer)
	mux.HandleFunc("GET /api/server/database-moves", s.databaseMoves) // database_moves.go
	mux.HandleFunc("POST /api/server/database-moves", s.moveDatabase)
	mux.HandleFunc("POST /api/server/database-moves/check", s.checkDatabaseMove)
	mux.HandleFunc("DELETE /api/server/database-copies/{id}", s.deleteDatabaseCopy)
	mux.HandleFunc("GET /api/server/mariadb-upgrade", s.mariadbUpgrade)
	mux.HandleFunc("POST /api/server/mariadb-upgrade", s.mariadbUpgrade)
	mux.HandleFunc("DELETE /api/server/mariadb-upgrade/copies", s.mariadbUpgradeClean)
	mux.HandleFunc("GET /api/server/os-updates", s.osUpdates)
	mux.HandleFunc("POST /api/server/os-updates", s.osUpdates)
	mux.HandleFunc("GET /api/server/updates", s.serverUpdates)
	mux.HandleFunc("PATCH /api/server/updates", s.serverUpdates)
	mux.HandleFunc("POST /api/server/updates/check", s.serverUpdateCheck)
	mux.HandleFunc("POST /api/server/updates/install", s.serverUpdateInstall)
	mux.HandleFunc("GET /api/server/time", s.serverTime)
	mux.HandleFunc("GET /api/server/panel-backups", s.panelBackups)
	mux.HandleFunc("GET /api/server/drift", s.serverDrift)
	mux.HandleFunc("POST /api/server/drift", s.serverDrift)
	mux.HandleFunc("POST /api/server/drift/repair", s.serverDriftRepair)
	mux.HandleFunc("GET /api/server/log-retention", s.serverLogRetention)
	mux.HandleFunc("PUT /api/server/log-retention", s.serverLogRetention)
	mux.HandleFunc("POST /api/server/panel-backups", s.panelBackups)
	mux.HandleFunc("GET /api/server/panel-backup-key", s.panelBackupKey)
	mux.HandleFunc("POST /api/server/panel-backup-key", s.panelBackupKey)
	mux.HandleFunc("GET /api/server/addresses", s.serverAddresses)
	mux.HandleFunc("PUT /api/server/addresses", s.serverAddresses)
	mux.HandleFunc("POST /api/server/addresses", s.addServerAddresses)
	mux.HandleFunc("DELETE /api/server/addresses", s.removeServerAddress)
	mux.HandleFunc("GET /api/server/ip-moves", s.getIPMove)
	mux.HandleFunc("POST /api/server/ip-moves", s.createIPMove)
	mux.HandleFunc("POST /api/server/ip-moves/{id}", s.stepIPMove)
	mux.HandleFunc("GET /api/server/address", s.serverAddress)
	mux.HandleFunc("PUT /api/server/address", s.serverAddress)
	mux.HandleFunc("PATCH /api/server/time", s.serverTime)
	mux.HandleFunc("GET /api/server/ptr", s.serverPTR)
	mux.HandleFunc("GET /api/server/reverse-zones", s.reverseZones)
	mux.HandleFunc("POST /api/server/reverse-zones", s.reverseZones)
	mux.HandleFunc("DELETE /api/server/reverse-zones/{id}", s.deleteReverseZone)
	mux.HandleFunc("PUT /api/server/reverse-zones/{id}/records", s.reverseRecord)
	mux.HandleFunc("DELETE /api/server/reverse-zones/{id}/records", s.reverseRecord)
	mux.HandleFunc("GET /api/server/config/postfix", s.serverPostfix)
	mux.HandleFunc("PATCH /api/server/config/postfix", s.serverPostfix)
	mux.HandleFunc("GET /api/server/watchdog", s.serverWatchdog)
	mux.HandleFunc("PATCH /api/server/watchdog", s.serverWatchdog)
	mux.HandleFunc("GET /api/server/config/{target}", s.serverConfigFile)
	mux.HandleFunc("PUT /api/server/config/{target}", s.serverConfigFile)
	mux.HandleFunc("GET /api/php/fpm-global", s.phpFPMGlobal)
	mux.HandleFunc("PUT /api/php/fpm-global", s.phpFPMGlobal)
	mux.HandleFunc("GET /api/security/bruteforce", s.bruteForce)
	mux.HandleFunc("PATCH /api/security/bruteforce", s.updateBruteForce)
	mux.HandleFunc("POST /api/security/bruteforce/reset", s.resetBruteForceCounters)
	mux.HandleFunc("POST /api/security/bruteforce/collect", s.collectBruteForceEvents)
	mux.HandleFunc("POST /api/security/allowlist", s.addAllowlist)
	mux.HandleFunc("DELETE /api/security/allowlist/{id}", s.deleteAllowlist)
	mux.HandleFunc("PATCH /api/security/countries", s.setCountryPolicy)
	mux.HandleFunc("POST /api/security/countries/cidr", s.addCountryCIDR)
	mux.HandleFunc("DELETE /api/security/countries/cidr/{id}", s.deleteCountryCIDR)
	mux.HandleFunc("GET /api/feature-lists", s.listFeatureLists)
	mux.HandleFunc("POST /api/feature-lists", s.createFeatureList)
	mux.HandleFunc("PATCH /api/feature-lists/{id}", s.updateFeatureList)
	mux.HandleFunc("DELETE /api/feature-lists/{id}", s.deleteFeatureList)
	mux.HandleFunc("GET /api/accounts/{id}/features", s.accountFeatures)
	mux.HandleFunc("GET /api/system/layout", s.systemLayout)
	mux.HandleFunc("GET /api/tokens", s.listTokens)
	mux.HandleFunc("POST /api/tokens", s.createToken)
	mux.HandleFunc("DELETE /api/tokens/{id}", s.revokeToken)
	mux.HandleFunc("GET /api/settings", s.getSettings)
	mux.HandleFunc("PATCH /api/settings", s.updateSettings)

	sub, _ := fs.Sub(webFS, "web")
	assets := http.FileServer(http.FS(sub))
	// no-cache: after an update a reload must run the new scripts (they have no version in their names).
	mux.Handle("GET /assets/", http.StripPrefix("/assets/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-cache")
		assets.ServeHTTP(w, r)
	})))
	mux.HandleFunc("GET /", s.index)
	mux.HandleFunc("GET /favicon.svg", s.favicon)

	return apiV1(s.middleware(s.auditRoutes(mux)))
}

// index serves the single-page UI for every path that is not an API route.
func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeError(w, http.StatusNotFound, "not_found", "Endpoint not found")
		return
	}
	raw, err := webFS.ReadFile("web/index.html")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", "UI unavailable")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(raw)
}

func (s *Server) favicon(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/svg+xml")
	_, _ = w.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#1a110d"/><circle cx="32" cy="32" r="15" fill="none" stroke="#ff9147" stroke-width="8"/></svg>`))
}

// apiV1 serves every /api/... route also as /api/v1/..., the versioned address for
// integrations (WHMCS, scripts, the otono CLI). It rewrites the path before anything else
// runs, so authentication, scopes and CSRF see exactly the unversioned route. A future
// incompatible change gets /api/v2 while /api/v1 keeps answering as documented.
func apiV1(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rest, ok := strings.CutPrefix(r.URL.Path, "/api/v1/"); ok {
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/api/" + rest
			r2.URL.RawPath = ""
			next.ServeHTTP(w, r2)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// middleware sets the security headers and authenticates /api/ requests: a cookie session
// first, then a Bearer API token. A session must send its CSRF token on unsafe methods. A
// token has no CSRF token; it needs the scope of the path instead. Public paths: sign-in,
// SSO, password reset, health, and GET of branding and i18n. Roles are not checked here.
func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'") // no form-action: the WordPress sign-in posts to the site from a blank tab, which inherits this policy
		if r.TLS != nil {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000") // browsers then use HTTPS for this host name on every port
		}
		// CSF's frame is sandboxed, so no cookie reaches it: the key in its address signs it in.
		if strings.HasPrefix(r.URL.Path, csfFramePrefix) {
			sess := s.csfFrameSession(r)
			if sess == nil || sess.User.Role != "admin" || !s.adminAddressOK(clientIP(r)) || s.onUserPort(r) {
				writeError(w, http.StatusForbidden, "forbidden", "Open CSF from the panel's CSF page")
				return
			}
			ctx := context.WithValue(r.Context(), userKey, sess.User)
			next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, sessionKey, sess)))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/auth/login" && r.URL.Path != "/api/auth/sso" && r.URL.Path != "/api/auth/password-reset" && r.URL.Path != "/api/auth/password-reset/confirm" && !strings.HasPrefix(r.URL.Path, "/api/auth/oidc/") && r.URL.Path != "/api/health" && !(r.URL.Path == "/api/branding" && r.Method == http.MethodGet) && !((r.URL.Path == "/api/i18n" || strings.HasPrefix(r.URL.Path, "/api/i18n/")) && r.Method == http.MethodGet) {
			sess, err := s.sessionFromRequest(r)
			if err != nil {
				if tokUser, tokScopes, tokOK := s.tokenUser(r); tokOK {
					if !hasScope(tokScopes, requiredScope(r.Method, r.URL.Path)) {
						writeError(w, http.StatusForbidden, "scope_denied", "API token does not grant this operation")
						return
					}
					ctx := context.WithValue(r.Context(), userKey, tokUser)
					ctx = context.WithValue(ctx, scopesKey, tokScopes)
					r = r.WithContext(ctx)
				} else if tokUser, grant, tokOK := s.accountToken(r); tokOK {
					r = withGrant(r, tokUser, grant)
				} else {
					writeError(w, http.StatusUnauthorized, "unauthorized", "Sign in required")
					return
				}
			} else {
				if isUnsafe(r.Method) && r.Header.Get("X-CSRF-Token") != sess.CSRF {
					writeError(w, http.StatusForbidden, "csrf_invalid", "Security token expired; refresh and retry")
					return
				}
				ctx := context.WithValue(r.Context(), userKey, sess.User)
				ctx = context.WithValue(ctx, sessionKey, sess)
				r = r.WithContext(ctx)
				// An extra user of an account works on it as "account", within its grant (access.go).
				if sess.User.Role == "subuser" {
					grant, err := s.subuserGrant(sess.User.ID)
					if err != nil {
						writeError(w, http.StatusUnauthorized, "unauthorized", "Sign in required")
						return
					}
					sess.User.Role = "account"
					r = withGrant(r, sess.User, grant)
				}
			}
			// An administrator's API token was checked against the same list, or its own (tokenUser).
			if sess := sessionFrom(r); sess != nil && sess.User.Role == "admin" && !s.adminAddressOK(clientIP(r)) {
				writeError(w, http.StatusUnauthorized, "admin_address", "Administrators may not work from this address")
				return
			}
			// The same rule for an admin session or admin API token that reaches the account port.
			if u := currentUser(r); u != nil && u.Role == "admin" && s.onUserPort(r) {
				writeError(w, http.StatusForbidden, "admin_port", "Use the administrator panel")
				return
			}
			// One central rule on top of each handler's own check: these areas are for
			// administrators only, whatever a handler does (or forgets to do) further down.
			if u := currentUser(r); u != nil && u.Role != "admin" && adminOnlyPath(r.URL.Path) {
				writeError(w, http.StatusForbidden, "forbidden", "Administrator access required")
				return
			}
			if s.passwordChangeRequired(r) {
				writeError(w, http.StatusForbidden, "password_change_required", "You must change your password before continuing")
				return
			}
			// Closed by default: an extra user or a token of an account reaches only the routes of
			// its areas. Before the kept answers below, which must not go around it.
			if !s.gateAccess(w, r, next) {
				return
			}
			// Uploads (multipart) are left out: their bodies are large and not held in memory.
			if key := r.Header.Get("Idempotency-Key"); key != "" && isUnsafe(r.Method) && !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
				if u := currentUser(r); u != nil {
					s.idempotent(w, r, key, u.ID, next)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// dummyPasswordHash is a real Argon2id hash of a random value, made once. Sign-in checks
// an unknown user name against it, so that path costs as much time as a real one.
var dummyPasswordHash = sync.OnceValue(func() string {
	hash, _ := security.HashPassword(security.RandomToken(24))
	return hash
})

// isUnsafe reports whether the method changes state and so needs the CSRF token.
func isUnsafe(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// sessionFromRequest loads the session named by this port's cookie. The user must be
// active, and an account user or sub-user needs an active hosting account.
func (s *Server) sessionFromRequest(r *http.Request) (*session, error) {
	cookie, err := r.Cookie(s.sessionCookie(r))
	if err != nil || cookie.Value == "" {
		return nil, sql.ErrNoRows
	}
	hash := security.HashToken(cookie.Value)
	return s.sessionByHash(r, hash)
}

// notDisabledReseller leaves out a reseller (user u) an administrator disabled: that sets
// resellers.status, not the user's own.
const notDisabledReseller = "NOT EXISTS (SELECT 1 FROM resellers r WHERE r.user_id=u.id AND r.status<>'active' AND u.role='reseller')"

// maySignIn: an account user or an extra user needs an active hosting account, a reseller must not
// be disabled.
func (s *Server) maySignIn(user store.User) bool {
	switch user.Role {
	case "account", "subuser":
		return s.resettable(user.ID, user.Role, user.Status)
	case "reseller":
		var allowed int
		err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM users u WHERE u.id=? AND "+notDisabledReseller, user.ID).Scan(&allowed)
		return err == nil && allowed > 0
	}
	return true
}

// sessionByHash loads the session with this token hash, with the same checks.
func (s *Server) sessionByHash(r *http.Request, hash string) (*session, error) {
	var sess session
	var lastLogin sql.NullTime
	var sessionIP string
	err := s.Store.DB.QueryRow(`SELECT s.token_hash,s.csrf_token,s.expires_at,s.client_ip,u.id,u.username,u.email,u.role,u.status,u.created_at,u.last_login_at
		FROM sessions s JOIN users u ON u.id=s.user_id
		WHERE s.token_hash=? AND s.expires_at > UTC_TIMESTAMP(3) AND u.status='active'
		AND (u.role <> 'account' OR EXISTS (SELECT 1 FROM accounts a WHERE a.user_id=u.id AND a.status='active'))
		AND (u.role <> 'subuser' OR EXISTS (SELECT 1 FROM subuser_accounts sa JOIN accounts a ON a.id=sa.account_id WHERE sa.user_id=u.id AND a.status='active'))
		AND `+notDisabledReseller, hash).Scan(
		&sess.TokenHash, &sess.CSRF, &sess.ExpiresAt, &sessionIP, &sess.User.ID, &sess.User.Username, &sess.User.Email,
		&sess.User.Role, &sess.User.Status, &sess.User.CreatedAt, &lastLogin)
	if lastLogin.Valid {
		sess.User.LastLoginAt = &lastLogin.Time
	}
	if err != nil {
		return nil, err
	}
	if sess.User.Role == "account" && !s.openerAddressOK(hash, clientIP(r)) {
		return nil, sql.ErrNoRows
	}
	// Tweak setting: a session used from another address is ended (a stolen cookie is useless elsewhere).
	// Sessions from before the column existed have no address and are not checked.
	if sessionIP != "" && sessionIP != clientIP(r) && s.Store.TweakBool("security.bind_session_ip") {
		// With the account panels it opened, as a sign-out does.
		_, _ = s.Store.DB.Exec("DELETE FROM sessions WHERE token_hash=? OR parent_hash=?", hash, hash)
		return nil, sql.ErrNoRows
	}
	_, _ = s.Store.DB.Exec("UPDATE sessions SET last_seen_at=UTC_TIMESTAMP(3) WHERE token_hash=?", hash)
	return &sess, nil
}

// clientIP is the peer address of the connection. Proxy headers are not trusted.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// tokenUser authenticates an administrator's Bearer API token (an account user's: accountToken):
// not revoked, not expired, owner active, and the client inside the token's IP allowlist. It
// returns the owner and the token's scopes.
func (s *Server) tokenUser(r *http.Request) (store.User, string, bool) {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer otono_") {
		return store.User{}, "", false
	}
	var user store.User
	var scopes, ipAllowlist string
	var lastLogin sql.NullTime
	err := s.Store.DB.QueryRow(`SELECT u.id,u.username,u.email,u.role,u.status,u.created_at,u.last_login_at,t.scopes,t.ip_allowlist
		FROM api_tokens t JOIN users u ON u.id=t.user_id
		WHERE t.token_hash=? AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at>UTC_TIMESTAMP(3)) AND u.status='active' AND t.account_id IS NULL AND `+notDisabledReseller,
		security.HashToken(strings.TrimPrefix(header, "Bearer "))).Scan(
		&user.ID, &user.Username, &user.Email, &user.Role, &user.Status, &user.CreatedAt, &lastLogin, &scopes, &ipAllowlist)
	if err != nil {
		return store.User{}, "", false
	}
	if !tokenIPAllowed(clientIP(r), ipAllowlist) {
		return store.User{}, "", false
	}
	// A token with addresses of its own follows those; without any, the administrators' list.
	if user.Role == "admin" && strings.TrimSpace(ipAllowlist) == "" && !s.adminAddressOK(clientIP(r)) {
		return store.User{}, "", false
	}
	if lastLogin.Valid {
		user.LastLoginAt = &lastLogin.Time
	}
	_, _ = s.Store.DB.Exec("UPDATE api_tokens SET last_used_at=UTC_TIMESTAMP(3) WHERE token_hash=?", security.HashToken(strings.TrimPrefix(header, "Bearer ")))
	return user, scopes, true
}

// hasScope reports whether the comma-separated scopes grant required. "admin" and "*"
// grant everything.
func hasScope(scopes, required string) bool {
	if scopes == "admin" || scopes == "*" {
		return true
	}
	for _, scope := range strings.Split(scopes, ",") {
		scope = strings.TrimSpace(scope)
		if scope == required || scope == "admin" || scope == "*" {
			return true
		}
	}
	return false
}

// requiredScope maps a request to the token scope it needs: <area>.read for GET and HEAD,
// <area>.write otherwise. A path outside the table needs the admin scope.
func requiredScope(method, path string) string {
	if path == "/api/whmcs" {
		return "whmcs"
	}
	// Download as zip packs a temporary archive into the home: it writes.
	if strings.HasSuffix(path, "/files/download-archive") {
		return "files.write"
	}
	// Site Publisher writes index.html: a file write, not a site setting.
	if strings.HasPrefix(path, "/api/sites/") && strings.HasSuffix(path, "/publish") {
		return "files.write"
	}
	prefixes := []struct{ prefix, scope string }{
		{"/api/accounts", "accounts"}, {"/api/packages", "packages"}, {"/api/nodes", "nodes"},
		{"/api/sites", "sites"}, {"/api/php", "php"}, {"/api/files", "files"},
		{"/api/dns", "dns"}, {"/api/mail", "mail"}, {"/api/databases", "databases"},
		{"/api/ftp", "ftp"}, {"/api/backups", "backups"}, {"/api/backup-destinations", "backups"},
		{"/api/certificates", "ssl"}, {"/api/ssl", "ssl"}, {"/api/security", "security"},
		{"/api/geoip", "security"}, {"/api/tokens", "tokens"}, {"/api/settings", "settings"},
		{"/api/monitoring", "monitoring"}, {"/api/metrics", "monitoring"},
		{"/api/migrations", "migrations"}, {"/api/feature-lists", "features"},
		{"/api/account", "accounts"},
	}
	for _, item := range prefixes {
		if strings.HasPrefix(path, item.prefix) {
			if method == http.MethodGet || method == http.MethodHead {
				return item.scope + ".read"
			}
			return item.scope + ".write"
		}
	}
	return "admin"
}

// login: POST /api/auth/login {username, password, code}. Order: brute-force and country
// block, password, an active hosting account, then the TOTP code or a one-time recovery
// code. Every refusal before the second factor gives the same answer.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !decode(w, r, &body) {
		return
	}
	body.Username = strings.ToLower(strings.TrimSpace(body.Username))
	ip := clientIP(r)
	// login_failures.username holds 64 characters: a longer name would not be counted, so its
	// tries would never lock the address.
	if len(body.Username) > 64 {
		body.Username = strings.ToValidUTF8(body.Username[:64], "") // never half a character: that insert fails too
	}
	// Each password check takes 64 MiB and a slot (security.HashBusy): refuse a flood early,
	// without counting it, so it cannot lock anyone out either.
	release, free := loginSlot(ip)
	if !free || (security.HashBusy() && !s.ipAllowed(ip)) {
		if free {
			release()
		}
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusTooManyRequests, "busy", "Too many sign-ins at once. Try again in a few seconds.")
		return
	}
	defer release()
	try, own := s.recordTry(ip, body.Username), 1
	if try == 0 {
		own = 0 // not recorded: nothing of ours to leave out of the count
	}
	if blocked := s.loginBlockedOver(ip, body.Username, own); blocked != "" {
		// Not counted as a failure: retries during the block would extend it without end.
		s.forgetTry(try)
		_ = s.Store.Audit(0, body.Username, "auth.blocked", "user", blocked, map[string]any{"ip": ip})
		time.Sleep(250 * time.Millisecond)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid username or password")
		return
	}
	var user store.User
	var hash string
	var lastLogin sql.NullTime
	err := s.Store.DB.QueryRow(`SELECT id,username,email,password_hash,role,status,created_at,last_login_at FROM users WHERE username=?`, body.Username).Scan(
		&user.ID, &user.Username, &user.Email, &hash, &user.Role, &user.Status, &user.CreatedAt, &lastLogin)
	if lastLogin.Valid {
		user.LastLoginAt = &lastLogin.Time
	}
	// The hash check always runs, also for an unknown name, so the response time does not
	// tell which user names exist.
	checkHash := hash
	if err != nil || checkHash == "" {
		checkHash = dummyPasswordHash()
	}
	passwordOK := security.VerifyPassword(body.Password, checkHash) && err == nil
	// Administrators sign in on the administrator port only, so host-access rules on that
	// port cannot be bypassed through the account port. The answer is the same as for a
	// wrong password, so it does not confirm the password.
	if err == nil && user.Role == "admin" && s.onUserPort(r) {
		time.Sleep(250 * time.Millisecond)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid username or password")
		return
	}
	// The same answer for an administrator at an address that is not on the list.
	if err == nil && user.Role == "admin" && !s.adminAddressOK(ip) {
		if passwordOK {
			_ = s.Store.Audit(user.ID, user.Username, "auth.address_refused", "user", security.Itoa(user.ID), map[string]any{"ip": ip})
		}
		time.Sleep(250 * time.Millisecond)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid username or password")
		return
	}
	if err != nil || user.Status != "active" || !passwordOK {
		time.Sleep(250 * time.Millisecond)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid username or password")
		return
	}
	// The password was right: the try is not a failure. A wrong authenticator code records its own.
	s.forgetTry(try)
	if !s.maySignIn(user) {
		time.Sleep(250 * time.Millisecond)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "Invalid username or password")
		return
	}
	if !s.secondFactor(w, user, body.Code, ip) {
		return
	}
	csrf, ok := s.startSession(w, r, user, "auth.login", nil)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, s.signedIn(user, csrf))
}

// sessionFrom returns the cookie session of the request, or nil for an API token.
func sessionFrom(r *http.Request) *session {
	sess, _ := r.Context().Value(sessionKey).(*session)
	return sess
}

// currentUser returns the authenticated user (session or token), or nil.
func currentUser(r *http.Request) *store.User {
	user, _ := r.Context().Value(userKey).(store.User)
	if user.ID == 0 {
		return nil
	}
	return &user
}

// logout: POST /api/auth/logout. Deletes the session and clears the cookie.
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if sess := sessionFrom(r); sess != nil {
		// parent_hash: the account panels this administrator session opened end with it.
		_, _ = s.Store.DB.Exec("DELETE FROM sessions WHERE token_hash=? OR parent_hash=?", sess.TokenHash, sess.TokenHash)
		_ = s.Store.Audit(sess.User.ID, sess.User.Username, "auth.logout", "user", security.Itoa(sess.User.ID), nil)
	}
	http.SetCookie(w, &http.Cookie{Name: s.sessionCookie(r), Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// me: GET /api/me. The UI reads the user and the CSRF token here after a reload. Cookie
// sessions only.
func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	if sess == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Sign in required")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": sess.User, "csrf": sess.CSRF, "access": accessView(grantOf(r)), "setup": s.setupOpen(sess.User.Role)})
}

// dashboard: GET /api/dashboard. Server-wide counts and the latest jobs.
func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var accounts, sites, dbs, nodes, packages int
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM accounts WHERE status <> 'terminated'").Scan(&accounts)
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM sites").Scan(&sites)
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM account_databases").Scan(&dbs)
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM nodes").Scan(&nodes)
	_ = s.Store.DB.QueryRow("SELECT COUNT(*) FROM packages").Scan(&packages)
	rows, _ := s.Store.DB.Query("SELECT id,type,status,COALESCE(error,''),created_at FROM jobs ORDER BY id DESC LIMIT 8")
	jobs := []store.Job{}
	if rows != nil {
		defer rows.Close()
		for rows.Next() {
			var j store.Job
			if rows.Scan(&j.ID, &j.Type, &j.Status, &j.Error, &j.CreatedAt) == nil {
				jobs = append(jobs, j)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"counts":  map[string]int{"accounts": accounts, "sites": sites, "databases": dbs, "nodes": nodes, "packages": packages},
		"jobs":    jobs,
		"company": s.Store.TweakString("panel.company"),
	})
}

// decode reads a JSON body of at most 2 MB into target. It writes a 400 on failure.
func decode(w http.ResponseWriter, r *http.Request, target any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	if err := json.NewDecoder(r.Body).Decode(target); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "Invalid request body")
		return false
	}
	auditBody(r, target)
	return true
}

// writeJSON writes value as JSON. no-store keeps API answers out of caches.
func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// writeError writes the error envelope {"error": {"code", "message"}}.
func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": map[string]string{"code": code, "message": message}})
}

// isUnique reports a duplicate-key error from MariaDB.
func isUnique(err error) bool { return store.IsDuplicate(err) }

// adminOnlyPrefixes are API areas where every handler starts with requireAdmin. The
// middleware refuses everyone else there before the handler runs (defence in depth: a new
// handler in these areas that forgets requireAdmin is still closed). Areas mixing roles
// (/api/accounts, /api/mail, /api/sites, ...) keep their per-handler checks.
var adminOnlyPrefixes = []string{
	"/api/apps", "/api/audit", "/api/backup-destinations", "/api/cron", "/api/dashboard", "/api/domains",
	"/api/feature-lists", "/api/firewall", "/api/geoip", "/api/git", "/api/ip-blocker", "/api/jobs",
	"/api/metrics", "/api/migrations", "/api/monitoring", "/api/nodes", "/api/notifications", "/api/packages",
	"/api/reseller-ips", "/api/resellers", "/api/server", "/api/settings", "/api/setup", "/api/ssl", "/api/stats",
	"/api/system", "/api/tokens", "/api/webhooks", "/api/wordpress",
}

// adminOnlyPath reports whether path is one of adminOnlyPrefixes or below one.
func adminOnlyPath(path string) bool {
	for _, p := range adminOnlyPrefixes {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

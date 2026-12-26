package api

// The one list of routes an account's extra users and API tokens can reach (access.go). A route
// that is not here is refused to them. Leave out what only the account owner may do:
// TestAccountRoutesClassified fails until a new account route is in this list or in its own list
// of owner-only routes.

import "strings"

const (
	areaBase = "base" // any user or token of the account
	areaSelf = "self" // the signed-in person's own login: users, never tokens
)

// routeRule says who may call a route.
type routeRule struct {
	area    string // an accessAreas key, areaBase or areaSelf
	and     string // "+dns": a second area that is needed too
	session bool   // "session": opens a browser login or a shell, never for a token
	write   bool   // "write": changes something although the method is GET
	read    bool   // "read": changes nothing although the method is POST
}

// routeTable: per area, one registered pattern a line, then its flags. Whatever runs a program as
// the account's Linux user, or reads or writes any file of the home, belongs in an area marked Full.
var routeTable = map[string]string{
	areaBase: `
		GET /api/account/overview
		GET /api/account/features
		GET /api/account/sites
		GET /api/activity
		GET /api/activity/{id}`,
	areaSelf: `
		GET /api/me
		GET /api/me/contact
		PUT /api/me/contact
		GET /api/me/language
		PUT /api/me/language
		GET /api/me/design
		PUT /api/me/design
		GET /api/me/identities
		POST /api/me/identities
		DELETE /api/me/identities/{id}
		GET /api/2fa
		POST /api/2fa/setup
		POST /api/2fa/enable
		POST /api/2fa/disable
		POST /api/account/password
		GET /api/security/password-policy/me
		POST /api/auth/logout`,
	"files": `
		GET /api/account/files
		GET /api/account/files/read
		GET /api/account/files/download
		GET /api/account/files/download-archive write
		POST /api/account/files/upload
		POST /api/account/files/write
		POST /api/account/files/mkdir
		POST /api/account/files/delete
		POST /api/account/files/rename
		POST /api/account/files/copy
		POST /api/account/files/chmod
		POST /api/account/files/archive
		POST /api/account/files/images
		POST /api/account/files/extract
		GET /api/account/files/privacy
		POST /api/account/files/privacy
		DELETE /api/account/files/privacy
		POST /api/account/malware/quarantine/{id}/restore
		GET /api/account/files/leech
		PUT /api/account/files/leech
		DELETE /api/account/files/leech
		POST /api/account/files/leech/reenable
		GET /api/files/webdisk
		POST /api/files/webdisk
		PATCH /api/files/webdisk/{id}
		DELETE /api/files/webdisk/{id}
		GET /api/ftp
		POST /api/ftp
		DELETE /api/ftp/{id}
		GET /api/site-publisher/templates
		POST /api/sites/{id}/publish`,
	"backups": `
		GET /api/account/backups
		POST /api/account/backups
		POST /api/account/backups/{id}/restore
		GET /api/account/backups/{id}/browse
		GET /api/account/backups/{id}/download
		GET /api/backups
		POST /api/backups`,
	"cron": `
		GET /api/account/cron
		POST /api/account/cron
		DELETE /api/account/cron/{index}`,
	"terminal": `
		GET /api/ssh/keys session
		POST /api/ssh/keys session
		DELETE /api/ssh/keys session
		POST /api/account/terminal session
		GET /api/account/terminal/ws session write`,
	"apps": `
		GET /api/account/git
		POST /api/account/git
		POST /api/account/git/{id}/deploy
		DELETE /api/account/git/{id}
		GET /api/account/apps
		POST /api/account/apps
		PUT /api/account/apps/{id}/domain
		POST /api/account/apps/{id}/action
		POST /api/account/wordpress
		GET /api/account/containers
		POST /api/account/containers
		PUT /api/account/containers/{id}
		DELETE /api/account/containers/{id}
		POST /api/account/containers/{id}/action
		GET /api/account/containers/{id}/logs
		GET /api/account/containers/{id}/usage
		POST /api/account/containers/compose
		POST /api/account/containers/registries
		DELETE /api/account/containers/registries/{id}
		GET /api/account/catalog
		POST /api/account/catalog/{key}
		GET /api/account/apps/{id}/wordpress
		POST /api/account/apps/{id}/wordpress/update
		POST /api/account/apps/{id}/wordpress/staging
		GET /api/account/wordpress/sites
		POST /api/account/wordpress/sites
		POST /api/account/wordpress/scan read
		GET /api/account/wordpress/search
		GET /api/account/wordpress/sites/{id}
		DELETE /api/account/wordpress/sites/{id}
		POST /api/account/wordpress/sites/{id}/action
		POST /api/account/wordpress/sites/{id}/login session
		POST /api/account/wordpress/sites/{id}/extensions
		POST /api/account/wordpress/sites/{id}/clone
		POST /api/account/wordpress/sites/{id}/push
		POST /api/account/lscache/plugin
		GET /api/account/redis
		POST /api/account/redis
		GET /api/account/software/{kind}
		POST /api/account/software/{kind}`,
	"databases": `
		GET /api/account/databases
		GET /api/databases
		POST /api/databases
		DELETE /api/databases/{id}
		POST /api/databases/{id}/password
		PATCH /api/databases/{id}/remote
		POST /api/databases/{id}/rename
		POST /api/databases/{id}/repair
		GET /api/databases/queries
		POST /api/databases/queries/stop session
		GET /api/databases/users
		POST /api/databases/users
		DELETE /api/databases/users/{name}
		POST /api/databases/users/{name}/password
		PUT /api/databases/grants
		GET /api/databases/phpmyadmin
		POST /api/databases/phpmyadmin/sso session`,
	"dns": `
		GET /api/dns/zones
		POST /api/dns/zones
		GET /api/dns/zones/{id}
		POST /api/dns/zones/{id}/records
		GET /api/dns/zones/{id}/records
		DELETE /api/dns/records/{id}
		PATCH /api/dns/records/{id}
		POST /api/dns/zones/{id}/dnssec
		POST /api/dns/zones/{id}/ddns
		DELETE /api/dns/zones/{id}/ddns
		GET /api/dns/zones/{id}/export
		POST /api/dns/zones/{id}/import
		GET /api/dns/ttl
		POST /api/dns/ttl
		POST /api/tools/dns read
		POST /api/tools/traceroute read`,
	"mail": `
		GET /api/mail/domain-forwards
		PUT /api/mail/domains/{id}/forward
		POST /api/mail/import/{kind}
		GET /api/mail/archives
		PUT /api/mail/domains/{id}/archive
		GET /api/mail/mailboxes/{id}/repair
		POST /api/mail/mailboxes/{id}/repair
		GET /api/mail/mailboxes/{id}/calendars
		PUT /api/mail/mailboxes/{id}/calendars
		GET /api/mail/catchall
		PUT /api/mail/catchall
		GET /api/mail/lists
		POST /api/mail/lists
		PATCH /api/mail/lists/{id}
		DELETE /api/mail/lists/{id}
		GET /api/mail/lists/{id}/members
		GET /api/mail/gpg/keys
		POST /api/mail/gpg/keys/import
		POST /api/mail/gpg/keys/generate
		GET /api/mail/gpg/keys/{fingerprint}/export
		DELETE /api/mail/gpg/keys/{fingerprint}
		GET /api/mail/domains
		POST /api/mail/domains
		GET /api/mail/domains/{id}/routing
		PUT /api/mail/domains/{id}/routing
		GET /api/mail/domains/{id}/dmarc
		POST /api/mail/domains/{id}/dmarc +dns
		GET /api/mail/mailboxes
		POST /api/mail/mailboxes
		DELETE /api/mail/mailboxes/{id}
		PATCH /api/mail/mailboxes/{id}
		POST /api/mail/mailboxes/{id}/password
		POST /api/mail/mailboxes/{id}/webmail session
		GET /api/mail/mailboxes/{id}/cleanup
		POST /api/mail/mailboxes/{id}/cleanup
		GET /api/mail/mailboxes/{id}/import
		POST /api/mail/mailboxes/{id}/import
		GET /api/mail/forwarders
		POST /api/mail/forwarders
		DELETE /api/mail/forwarders/{id}
		GET /api/mail/autoresponders
		POST /api/mail/autoresponders
		GET /api/mail/filters
		POST /api/mail/filters
		DELETE /api/mail/filters/{id}
		GET /api/mail/security
		PATCH /api/mail/security
		GET /api/account/mail/tracking
		GET /api/mailfilter/domains
		PUT /api/mailfilter/domains/{domain}
		GET /api/mailfilter/log
		GET /api/mailfilter/quarantine
		GET /api/mailfilter/quarantine/{id}
		POST /api/mailfilter/quarantine/{id}/{action}
		GET /api/mailfilter/stats
		GET /api/mailfilter/delivery
		GET /api/mailfilter/dnsaudit
		POST /api/mailfilter/dnsaudit/repair +dns
		GET /api/mailfilter/archive/{id}
		POST /api/mailfilter/archive/{id}/deliver
		GET /api/mailfilter/archive/search`,
	"websites": `
		GET /api/account/domains
		POST /api/account/domains
		DELETE /api/account/domains/{id}
		PATCH /api/sites/{id}
		GET /api/sites/{id}/mime-types
		PUT /api/sites/{id}/mime-types
		GET /api/sites/{id}/compression
		PUT /api/sites/{id}/compression
		GET /api/sites/{id}/error-pages
		GET /api/sites/{id}/error-pages/{code}
		PUT /api/sites/{id}/error-pages/{code}
		DELETE /api/sites/{id}/error-pages/{code}
		GET /api/sites/{id}/htaccess/{kind}
		PATCH /api/sites/{id}/htaccess/{kind}
		GET /api/php/versions
		GET /api/php/userini
		PATCH /api/php/userini
		GET /api/php/site-settings
		PUT /api/php/site-settings
		GET /api/certificates
		POST /api/certificates/issue
		POST /api/certificates/import
		GET /api/certificates/requests
		POST /api/certificates/requests
		POST /api/certificates/requests/{id}/install
		DELETE /api/certificates/requests/{id}
		GET /api/account/cache
		PATCH /api/account/cache
		POST /api/account/cache/purge
		GET /api/account/lscache
		PATCH /api/account/lscache
		POST /api/account/lscache/purge
		GET /api/account/ip-blocker
		POST /api/account/ip-blocker
		DELETE /api/account/ip-blocker/{id}
		GET /api/account/waf
		PATCH /api/account/waf
		GET /api/account/malware
		POST /api/account/malware
		POST /api/account/malware/findings/{id}/quarantine`,
	"stats": `
		GET /api/account/stats
		GET /api/account/metrics
		GET /api/account/resources
		GET /api/disk-usage
		GET /api/sites/{id}/log
		GET /api/sites/{id}/raw-logs
		GET /api/sites/{id}/raw-logs/download`,
}

// accountRoutes is routeTable by registered pattern.
var accountRoutes = parseRouteTable(routeTable)

// parseRouteTable panics on a mistake in the table: the panel must not start with a rule that
// means something else than it says.
func parseRouteTable(table map[string]string) map[string]routeRule {
	out := map[string]routeRule{}
	for area, lines := range table {
		for _, line := range strings.Split(strings.TrimSpace(lines), "\n") {
			fields := strings.Fields(line)
			pattern := fields[0] + " " + fields[1]
			if _, twice := out[pattern]; twice {
				panic("route listed twice: " + pattern)
			}
			rule := routeRule{area: area}
			for _, flag := range fields[2:] {
				switch flag {
				case "+dns":
					rule.and = "dns"
				case "session":
					rule.session = true
				case "write":
					rule.write = true
				case "read":
					rule.read = true
				default:
					panic("unknown flag " + flag + " on " + pattern)
				}
			}
			out[pattern] = rule
		}
	}
	return out
}

package store

// Sites of one account with the same document root (a site and its aliases, or a subdomain on the
// same folder) share one LiteSpeed cache, as LiteSpeed asks: on when any of them has it on, and
// kept in a folder called after the oldest. s is the sites row of the query around them.
const (
	lscacheGroupSQL = `FROM sites g WHERE g.account_id=s.account_id AND g.document_root=s.document_root AND g.site_type<>'redirect' AND g.status<>'terminated'`

	// LSCacheOnSQL is 1 when the site's cache is on.
	LSCacheOnSQL = `COALESCE((SELECT MAX(g.lscache) ` + lscacheGroupSQL + `),0)`
	// LSCacheSiteSQL is the domain the cache folder is called after.
	LSCacheSiteSQL = `COALESCE((SELECT g.domain ` + lscacheGroupSQL + ` ORDER BY g.id LIMIT 1),s.domain)`
)

package worker

// Convert Addon Domain to Account (job account.convert, api convert_addon.go, docs/ACCOUNT_TOOLS.md).
//
// An addon domain of an account becomes an account of its own. The order is what keeps the
// source account whole when a step fails:
//
//  1. the new Linux user and home are made (agent account.provision without site or zone);
//  2. the addon's files and the mail of its domains are copied, never moved (agent
//     account.convert.copy streams tar from the source user to the new user: root reads
//     and writes nothing in either home);
//  3. only then the panel rows change owner, in one transaction (sites, mail domains, lists,
//     zones, certificates, apps, the chosen databases and database users);
//  4. the mailboxes' Dovecot lines switch to the new home, the sites are applied as the new
//     user, the old PHP pools go;
//  5. last, the source copies are moved aside to ~/.otono-converted/<job>/ of the source
//     account (as that user, never deleted): the administrator deletes them after checking.
//
// Every step can run twice, so the job is retryable: before step 3 it starts over (copies
// overwrite), after it the stored plan drives steps 4 and 5.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ConvertSite is one site that moves with the addon.
type ConvertSite struct {
	ID       int64  `json:"id"`
	ParentID int64  `json:"parentId"`
	Domain   string `json:"domain"`
	Type     string `json:"type"` // site_type: addon, subdomain, alias, redirect
	Root     string `json:"root"`
	NewRoot  string `json:"newRoot"`
}

// ConvertCopy is one folder copied from the source home to the new home, both relative.
type ConvertCopy struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// ConvertPlan is what a conversion moves; the API shows it and the job stores it.
type ConvertPlan struct {
	Domain  string        `json:"domain"`
	Sites   []ConvertSite `json:"sites"`
	Copies  []ConvertCopy `json:"copies"`
	Domains []string      `json:"domains"`
}

// convertReserved are home folders that are never a document root to move.
var convertReserved = map[string]bool{"mail": true, "logs": true, "tmp": true, ".ssh": true, "etc": true, ".trash": true, ".otono-converted": true, "public_ftp": true}

// convertPathRE is the agent's pattern for a copied folder (account_convert.go): checked
// here too, so the API refuses a root the agent would refuse after making the new user.
var convertPathRE = regexp.MustCompile(`^[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+)*$`)

// homeRel returns root relative to home, or ok false when root is not below home.
func homeRel(home, root string) (string, bool) {
	root = path.Clean(root)
	if !strings.HasPrefix(root, home+"/") {
		return "", false
	}
	return strings.TrimPrefix(root, home+"/"), true
}

// under reports whether p is base or below it (both clean, relative or absolute alike).
func under(p, base string) bool { return p == base || strings.HasPrefix(p, base+"/") }

// PlanConvert works out what moves when addon (one of sites, all of the source account)
// becomes the account at newHome. It refuses what would lose or break something: a root
// that is the home, public_html or a service folder, a root that holds a staying site's
// root, a sub-site root that holds the addon's.
func PlanConvert(srcHome, newHome string, addonID int64, sites []ConvertSite) (ConvertPlan, error) {
	var addon *ConvertSite
	for i := range sites {
		if sites[i].ID == addonID {
			addon = &sites[i]
		}
	}
	if addon == nil || addon.Type != "addon" {
		return ConvertPlan{}, errors.New("the domain is not an addon domain of this account")
	}
	plan := ConvertPlan{Domain: addon.Domain}
	moving := map[int64]bool{}
	for _, s := range sites {
		if s.ID == addon.ID || (s.Type != "main" && (s.ParentID == addon.ID || strings.HasSuffix(s.Domain, "."+addon.Domain))) {
			moving[s.ID] = true
		}
	}
	checkRoot := func(s ConvertSite) (string, error) {
		rel, ok := homeRel(srcHome, s.Root)
		if !ok || strings.Contains(rel, "..") {
			return "", fmt.Errorf("the document root of %s (%s) is not inside the account home", s.Domain, s.Root)
		}
		if len(rel) > 400 || !convertPathRE.MatchString(rel) {
			return "", fmt.Errorf("the document root of %s (%s) has characters the copy refuses: rename the folder first", s.Domain, rel)
		}
		first := strings.SplitN(rel, "/", 2)[0]
		if rel == "public_html" || convertReserved[first] {
			return "", fmt.Errorf("the document root of %s is %s: give the domain a folder of its own first", s.Domain, rel)
		}
		return rel, nil
	}
	addonRel, err := checkRoot(*addon)
	if err != nil {
		return ConvertPlan{}, err
	}
	plan.Copies = append(plan.Copies, ConvertCopy{From: addonRel, To: "public_html"})
	// Sub-sites in moving order: shorter roots first, so a folder holding another is copied once.
	list := []ConvertSite{}
	for _, s := range sites {
		if moving[s.ID] {
			list = append(list, s)
		}
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].ID == addon.ID || list[j].ID == addon.ID {
			return list[i].ID == addon.ID
		}
		return len(list[i].Root) < len(list[j].Root)
	})
	mapRoot := func(rel string) (string, bool) {
		for _, c := range plan.Copies {
			if under(rel, c.From) {
				return path.Join(newHome, c.To, strings.TrimPrefix(rel, c.From)), true
			}
		}
		return "", false
	}
	for _, s := range list {
		if s.Type == "redirect" {
			// No files: keep the root when it maps, else the new public_html.
			s.NewRoot = path.Join(newHome, "public_html")
			if rel, ok := homeRel(srcHome, s.Root); ok {
				if mapped, ok := mapRoot(rel); ok {
					s.NewRoot = mapped
				}
			}
			plan.Sites = append(plan.Sites, s)
			plan.Domains = append(plan.Domains, s.Domain)
			continue
		}
		rel, err := checkRoot(s)
		if err != nil {
			return ConvertPlan{}, err
		}
		if s.ID != addon.ID && under(addonRel, rel) && rel != addonRel {
			return ConvertPlan{}, fmt.Errorf("the document root of %s holds the addon's folder: give it a folder of its own first", s.Domain)
		}
		mapped, ok := mapRoot(rel)
		if !ok {
			plan.Copies = append(plan.Copies, ConvertCopy{From: rel, To: rel})
			mapped = path.Join(newHome, rel)
		}
		s.NewRoot = mapped
		plan.Sites = append(plan.Sites, s)
		plan.Domains = append(plan.Domains, s.Domain)
	}
	// A staying site whose root is a copied folder or inside one would lose its files when
	// the source copy is moved aside.
	for _, s := range sites {
		if moving[s.ID] || s.Type == "redirect" {
			continue
		}
		rel, ok := homeRel(srcHome, s.Root)
		if !ok {
			continue
		}
		for _, c := range plan.Copies {
			if under(rel, c.From) {
				return ConvertPlan{}, fmt.Errorf("%s stays with the account but its document root %s is inside %s, which moves", s.Domain, rel, c.From)
			}
		}
	}
	return plan, nil
}

// LoadConvertPlan reads the source account's sites and plans the conversion of addonID.
func LoadConvertPlan(db *sql.DB, accountID, addonID int64, srcHome, newHome string) (ConvertPlan, error) {
	rows, err := db.Query("SELECT id,COALESCE(parent_id,0),domain,site_type,document_root FROM sites WHERE account_id=?", accountID)
	if err != nil {
		return ConvertPlan{}, err
	}
	defer rows.Close()
	sites := []ConvertSite{}
	for rows.Next() {
		var s ConvertSite
		if err := rows.Scan(&s.ID, &s.ParentID, &s.Domain, &s.Type, &s.Root); err != nil {
			return ConvertPlan{}, err
		}
		sites = append(sites, s)
	}
	if err := rows.Err(); err != nil {
		return ConvertPlan{}, err
	}
	return PlanConvert(srcHome, newHome, addonID, sites)
}

// convertPayload is the account.convert job's payload (api convertAddon).
type convertPayload struct {
	AccountID    int64        `json:"accountId"` // the source: the job runs in its turn
	NewAccountID int64        `json:"newAccountId"`
	SiteID       int64        `json:"siteId"`
	Databases    []int64      `json:"databases"`
	DBUsers      []string     `json:"dbUsers"`
	Plan         *ConvertPlan `json:"plan"`
}

// convertAccount is one side of the conversion.
type convertAccount struct {
	username, home, status, endpoint string
}

func (w *Worker) convertLoad(id int64) (convertAccount, error) {
	var a convertAccount
	err := w.Store.DB.QueryRow(`SELECT a.username,a.home_dir,a.status,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, id).Scan(&a.username, &a.home, &a.status, &a.endpoint)
	return a, err
}

// convertAddon runs the account.convert job; see the top of this file.
func (w *Worker) convertAddon(jobID int64, raw []byte, step func(string, ...any), finish func(string, string)) {
	var p convertPayload
	_ = json.Unmarshal(raw, &p)
	done := []string{}
	fail := func(err error) {
		msg := err.Error()
		if len(done) > 0 {
			msg += " | done: " + strings.Join(done, "; ")
		}
		_, _ = w.Store.DB.Exec("UPDATE accounts SET provision_error=? WHERE id=? AND status='pending'", truncate(msg, 1000), p.NewAccountID)
		finish("failed", msg)
	}
	mark := func(format string, args ...any) {
		s := fmt.Sprintf(format, args...)
		done = append(done, s)
		step("%s", s)
	}
	src, err := w.convertLoad(p.AccountID)
	if err != nil {
		fail(fmt.Errorf("source account: %w", err))
		return
	}
	dst, err := w.convertLoad(p.NewAccountID)
	if err != nil {
		fail(fmt.Errorf("new account: %w", err))
		return
	}
	var siteAccount int64
	if err := w.Store.DB.QueryRow("SELECT account_id FROM sites WHERE id=?", p.SiteID).Scan(&siteAccount); err != nil {
		fail(fmt.Errorf("addon site: %w", err))
		return
	}
	moved := siteAccount == p.NewAccountID
	var plan ConvertPlan
	if !moved {
		if siteAccount != p.AccountID {
			fail(errors.New("the addon no longer belongs to the source account"))
			return
		}
		if src.status != "active" {
			fail(fmt.Errorf("the source account is %s; it must be active", src.status))
			return
		}
		if plan, err = LoadConvertPlan(w.Store.DB, p.AccountID, p.SiteID, src.home, dst.home); err != nil {
			fail(err)
			return
		}
		// A retry after the rows moved works from this plan (the source no longer has the sites).
		planJSON, _ := json.Marshal(plan)
		if _, err := w.Store.DB.Exec("UPDATE jobs SET payload=JSON_SET(payload,'$.plan',JSON_EXTRACT(?,'$')) WHERE id=?", string(planJSON), jobID); err != nil {
			fail(fmt.Errorf("store the plan: %w", err))
			return
		}
		if err := w.convertProvision(p.NewAccountID, dst); err != nil {
			fail(fmt.Errorf("create %s: %w", dst.username, err))
			return
		}
		mark("created user %s and home %s", dst.username, dst.home)
		for _, c := range plan.Copies {
			if _, err := w.Agent.Call(src.endpoint, "account.convert.copy", convertCopyCall(src, dst, "web", c.From, c.To, false)); err != nil {
				fail(fmt.Errorf("copy %s: %w", c.From, err))
				return
			}
			mark("copied %s to %s/%s", c.From, dst.home, c.To)
		}
		for _, d := range plan.Domains {
			res, err := w.Agent.Call(src.endpoint, "account.convert.copy", convertCopyCall(src, dst, "mail", "mail/"+d, "mail/"+d, false))
			if err != nil {
				fail(fmt.Errorf("copy mail of %s: %w", d, err))
				return
			}
			if copied, _ := res["copied"].(bool); copied {
				mark("copied mail of %s", d)
			}
		}
		if err := w.convertRows(p, plan, src.home, dst.home); err != nil {
			fail(fmt.Errorf("move panel records: %w", err))
			return
		}
		mark("moved the panel records to %s", dst.username)
	} else {
		if p.Plan == nil {
			fail(errors.New("the records moved but the job has no stored plan"))
			return
		}
		plan = *p.Plan
		step("records already moved: finishing")
	}
	// Mail: the lines switch to the new home, then mail delivered during the first copy follows.
	if _, err := w.Agent.Call(src.endpoint, "account.convert.mail", map[string]any{
		"fromUser": src.username, "fromHome": src.home, "toUser": dst.username, "toHome": dst.home, "domains": plan.Domains,
	}); err != nil {
		fail(fmt.Errorf("switch mailboxes: %w", err))
		return
	}
	for _, d := range plan.Domains {
		if _, err := w.Agent.Call(src.endpoint, "account.convert.copy", convertCopyCall(src, dst, "mail", "mail/"+d, "mail/"+d, true)); err != nil {
			fail(fmt.Errorf("copy new mail of %s: %w", d, err))
			return
		}
	}
	mark("mailboxes now in %s/mail", dst.home)
	if err := w.applyResources(p.NewAccountID, false); err != nil {
		step("resources: %v", err)
	}
	for _, s := range plan.Sites {
		endpoint, call, skip, err := w.sitePayload(s.ID)
		if err != nil {
			fail(fmt.Errorf("site %s: %w", s.Domain, err))
			return
		}
		if skip {
			// Not applied as the new user (suspended): the source's pools and files stay.
			fail(fmt.Errorf("site %s is suspended; unsuspend it and retry the job", s.Domain))
			return
		}
		if _, err := w.Agent.Call(endpoint, "site.apply", call); err != nil {
			_, _ = w.Store.DB.Exec("UPDATE sites SET status='failed' WHERE id=? AND status NOT IN ('suspended','terminated')", s.ID)
			fail(fmt.Errorf("apply %s: %w", s.Domain, err))
			return
		}
		_, _ = w.Store.DB.Exec("UPDATE sites SET status='active' WHERE id=? AND status NOT IN ('suspended','terminated')", s.ID)
		w.selfSignedFallback(endpoint, s.ID)
	}
	mark("applied %d site(s) as %s", len(plan.Sites), dst.username)
	paths := []string{}
	for _, c := range plan.Copies {
		paths = append(paths, c.From)
	}
	for _, d := range plan.Domains {
		paths = append(paths, "mail/"+d)
	}
	res, err := w.Agent.Call(src.endpoint, "account.convert.release", map[string]any{
		"fromUser": src.username, "fromHome": src.home, "domains": plan.Domains, "paths": paths, "stamp": strconv.FormatInt(jobID, 10),
	})
	if err != nil {
		fail(fmt.Errorf("release the source copies: %w", err))
		return
	}
	if aside, _ := res["aside"].(string); aside != "" {
		mark("source copies kept in %s/%s: delete them after checking", src.home, aside)
	}
	w.convertQueue(p.AccountID, p.NewAccountID, plan)
	for _, note := range w.convertLeftBehind(p.AccountID, src.home, plan) {
		step("stays with %s: %s", src.username, note)
	}
	_ = w.Store.Audit(0, "system", "account.convert.done", "account", strconv.FormatInt(p.NewAccountID, 10), map[string]any{"from": src.username, "domain": plan.Domain, "domains": plan.Domains, "steps": done})
	finish("completed", "")
}

// convertProvision makes the new account's user and home (no site, no zone: those exist).
func (w *Worker) convertProvision(accountID int64, dst convertAccount) error {
	var domain, featureListID, ipAddress, packageName string
	var diskMB, bandwidthMB, inodes int64
	if err := w.Store.DB.QueryRow(`SELECT a.domain,COALESCE(a.feature_list_id,''),a.ip_address,p.name,COALESCE(a.quota_override_mb,p.disk_mb),p.bandwidth_mb,p.max_inodes
		FROM accounts a JOIN packages p ON p.id=a.package_id WHERE a.id=?`, accountID).Scan(&domain, &featureListID, &ipAddress, &packageName, &diskMB, &bandwidthMB, &inodes); err != nil {
		return err
	}
	_, err := w.Agent.Call(dst.endpoint, "account.provision", map[string]any{
		"username": dst.username, "domain": domain, "homeDir": dst.home, "package": packageName,
		"featureListId": featureListID, "diskMb": diskMB, "bandwidthMb": bandwidthMB, "inodes": inodes, "ipAddress": ipAddress,
	})
	return err
}

func convertCopyCall(src, dst convertAccount, kind, from, to string, newOnly bool) map[string]any {
	return map[string]any{"fromUser": src.username, "fromHome": src.home, "toUser": dst.username, "toHome": dst.home,
		"kind": kind, "fromPath": from, "toPath": to, "newOnly": newOnly}
}

// convertRows gives the new account its rows in one transaction; any row that is not where
// the plan expects it (changed since the plan) rolls everything back.
func (w *Worker) convertRows(p convertPayload, plan ConvertPlan, srcHome, newHome string) error {
	tx, err := w.Store.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	src, dst := p.AccountID, p.NewAccountID
	for _, s := range plan.Sites {
		// A suspended site stays suspended.
		query := "UPDATE sites SET account_id=?, document_root=?, status=IF(status IN ('suspended','terminated'),status,'pending') WHERE id=? AND account_id=?"
		if s.Type == "addon" && s.Domain == plan.Domain {
			query = "UPDATE sites SET account_id=?, document_root=?, status=IF(status IN ('suspended','terminated'),status,'pending'), type='main', site_type='main', parent_id=NULL WHERE id=? AND account_id=?"
		}
		res, err := tx.Exec(query, dst, s.NewRoot, s.ID, src)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("site %s changed since the plan; start again", s.Domain)
		}
	}
	in, args := sqlIn(plan.Domains)
	mailIDs := []any{}
	rows, err := tx.Query("SELECT id FROM mail_domains WHERE account_id=? AND domain IN ("+in+")", append([]any{src}, args...)...)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			mailIDs = append(mailIDs, id)
		}
	}
	rows.Close()
	for _, q := range []string{
		"UPDATE mail_domains SET account_id=? WHERE account_id=? AND domain IN (" + in + ")",
		"UPDATE dns_zones SET account_id=? WHERE account_id=? AND domain IN (" + in + ")",
	} {
		if _, err := tx.Exec(q, append([]any{dst, src}, args...)...); err != nil {
			return err
		}
	}
	if len(mailIDs) > 0 {
		inIDs := strings.TrimSuffix(strings.Repeat("?,", len(mailIDs)), ",")
		if _, err := tx.Exec("UPDATE mailing_lists SET account_id=? WHERE domain_id IN ("+inIDs+")", append([]any{dst}, mailIDs...)...); err != nil {
			return err
		}
	}
	// Certificates of a moved domain or a name below it (www., a wildcard's base).
	if _, err := tx.Exec(`UPDATE certificates c SET c.account_id=? WHERE c.account_id=? AND EXISTS (SELECT 1 FROM sites s WHERE s.account_id=? AND s.domain IN (`+in+`)
		AND (c.domain=s.domain OR c.domain LIKE CONCAT('%.',s.domain)))`, append([]any{dst, src, dst}, args...)...); err != nil {
		return err
	}
	// Apps installed on a moved domain: their path follows the copy.
	appRows, err := tx.Query("SELECT id,app_root FROM app_services WHERE account_id=? AND domain IN ("+in+")", append([]any{src}, args...)...)
	if err != nil {
		return err
	}
	type app struct {
		id   int64
		root string
	}
	apps := []app{}
	for appRows.Next() {
		var a app
		if appRows.Scan(&a.id, &a.root) == nil {
			apps = append(apps, a)
		}
	}
	appRows.Close()
	for _, a := range apps {
		if _, err := tx.Exec("UPDATE app_services SET account_id=?, app_root=? WHERE id=?", dst, convertAppRoot(a.root, srcHome, newHome, plan.Copies), a.id); err != nil {
			return err
		}
	}
	for _, id := range p.Databases {
		res, err := tx.Exec("UPDATE account_databases SET account_id=? WHERE id=? AND account_id=?", dst, id, src)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("database %d is no longer the source account's", id)
		}
	}
	for _, u := range p.DBUsers {
		if _, err := tx.Exec("UPDATE account_database_users SET account_id=? WHERE username=? AND account_id=?", dst, u, src); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("UPDATE accounts SET status='active', provision_error='', provisioned_at=UTC_TIMESTAMP(3) WHERE id=?", dst); err != nil {
		return err
	}
	return tx.Commit()
}

// convertAppRoot maps an app's folder (relative to the home, or absolute) through the copies.
// A folder no copy holds stays as it was.
func convertAppRoot(root, srcHome, newHome string, copies []ConvertCopy) string {
	rel, abs := root, false
	if r, ok := homeRel(srcHome, root); ok {
		rel, abs = r, true
	}
	rel = strings.Trim(path.Clean(rel), "/")
	for _, c := range copies {
		if under(rel, c.From) {
			mapped := path.Join(c.To, strings.TrimPrefix(rel, c.From))
			if abs {
				return path.Join(newHome, mapped)
			}
			return mapped
		}
	}
	return root
}

// convertQueue queues what follows the move: zones, mail domains (maps, DKIM), Sieve
// scripts, the source's remaining PHP-selector sites and the sender maps.
func (w *Worker) convertQueue(srcID, dstID int64, plan ConvertPlan) {
	in, args := sqlIn(plan.Domains)
	db := w.Store.DB
	_, _ = db.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'dns.apply','queued',CONCAT('{"zoneId":',id,'}') FROM dns_zones WHERE account_id=? AND domain IN (`+in+`)`, append([]any{dstID}, args...)...)
	_, _ = db.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'mail.domain','queued',JSON_OBJECT('mailDomainId',id,'domain',domain) FROM mail_domains WHERE account_id=? AND domain IN (`+in+`)`, append([]any{dstID}, args...)...)
	rows, err := db.Query(`SELECT b.id FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id WHERE m.account_id=? AND m.domain IN (`+in+`)`, append([]any{dstID}, args...)...)
	if err == nil {
		ids := []int64{}
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				ids = append(ids, id)
			}
		}
		rows.Close()
		for _, id := range ids {
			_ = w.Store.QueueSieve(id)
		}
	}
	w.Store.QueuePHPSiteApply(srcID)
	w.ensureMailDomains(dstID)
	w.queueSenderIPs(false)
}

// convertLeftBehind names what the conversion does not move: FTP logins, Web Disk folders,
// protected folders and Git deployments that pointed into a moved folder, and cron jobs.
func (w *Worker) convertLeftBehind(srcID int64, srcHome string, plan ConvertPlan) []string {
	notes := []string{}
	inCopy := func(p string) bool {
		rel := p
		if r, ok := homeRel(srcHome, p); ok {
			rel = r
		}
		rel = strings.Trim(path.Clean(rel), "/")
		for _, c := range plan.Copies {
			if under(rel, c.From) {
				return true
			}
		}
		return false
	}
	scan := func(label, query string) {
		rows, err := w.Store.DB.Query(query, srcID)
		if err != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var name, p string
			if rows.Scan(&name, &p) == nil && inCopy(p) {
				notes = append(notes, label+" "+name+" ("+p+"): set it up again in the new account")
			}
		}
	}
	scan("FTP login", "SELECT username,home_dir FROM ftp_accounts WHERE account_id=?")
	scan("Web Disk login", "SELECT login,directory FROM webdisk_accounts WHERE account_id=?")
	scan("protected folder", "SELECT path,path FROM leech_protection WHERE account_id=?")
	scan("Git deployment", "SELECT repo_url,path FROM git_deployments WHERE account_id=?")
	notes = append(notes, "cron jobs (check the source account's crontab for paths into the moved folders)")
	return notes
}

// sqlIn returns "?,?,..." and the values for an IN list (an empty list matches nothing).
func sqlIn(values []string) (string, []any) {
	if len(values) == 0 {
		return "NULL", nil
	}
	args := make([]any, len(values))
	for i, v := range values {
		args[i] = v
	}
	return strings.TrimSuffix(strings.Repeat("?,", len(values)), ","), args
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

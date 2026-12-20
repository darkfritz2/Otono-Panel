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
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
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

// ConvertApp is one app (app_services row) that moves with the addon.
type ConvertApp struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Runtime string `json:"runtime"`
	Command string `json:"command"`
	Port    int    `json:"port"`
	Domain  string `json:"domain"`
	Status  string `json:"status"`
	Root    string `json:"root"`    // as stored: relative to the home, or absolute
	NewRoot string `json:"newRoot"` // the same form, through the copies
}

// Unit reports whether the app runs as a systemd unit of the account (agent apps.go).
func (a ConvertApp) Unit() bool {
	return a.Runtime == "node" || a.Runtime == "python" || a.Runtime == "ruby"
}

// ConvertPlan is what a conversion moves; the API shows it and the job stores it.
type ConvertPlan struct {
	Domain  string        `json:"domain"`
	Sites   []ConvertSite `json:"sites"`
	Copies  []ConvertCopy `json:"copies"`
	Domains []string      `json:"domains"`
	Apps    []ConvertApp  `json:"apps"`
}

// convertReserved are home folders that are never a document root to move.
var convertReserved = map[string]bool{"mail": true, "logs": true, "tmp": true, ".ssh": true, "etc": true, ".trash": true, ".otono-converted": true, "public_ftp": true}

// convertPathRE is the agent's pattern for a copied folder (account_convert.go): checked
// here too, so the API refuses a root the agent would refuse after making the new user.
var convertPathRE = regexp.MustCompile(`^[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+)*$`)

// convertAppRootRE is the agent's pattern for an app folder (apps.go appRootRE), relative.
var convertAppRootRE = regexp.MustCompile(`^[A-Za-z0-9._-][A-Za-z0-9._/-]{0,199}$`)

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

// PlanConvertApps adds the apps that move to plan: every app whose folder is inside a folder
// that moves (left behind, it would run from a folder moved aside), every app of a moved
// domain (WordPress, catalog apps) and the Node.js, Python and Ruby apps the administrator
// picked, whose folders are then copied to the same path. An app that cannot move whole is
// refused, and the error names every such app: one whose folder holds a folder that moves,
// an app of a moved domain that lives elsewhere, an app being deployed, a command that names
// the old home.
func PlanConvertApps(plan *ConvertPlan, srcHome, newHome string, sites []ConvertSite, apps []ConvertApp, picked []int64) error {
	pick := map[int64]bool{}
	for _, id := range picked {
		pick[id] = true
	}
	domains := map[string]bool{}
	for _, d := range plan.Domains {
		domains[d] = true
	}
	relOf := func(a ConvertApp) string {
		rel := a.Root
		if r, ok := homeRel(srcHome, a.Root); ok {
			rel = r
		}
		return strings.Trim(path.Clean(rel), "/")
	}
	inCopies := func(rel string) bool {
		for _, c := range plan.Copies {
			if under(rel, c.From) {
				return true
			}
		}
		return false
	}
	problems := []string{}
	refuse := func(a ConvertApp, format string, args ...any) {
		problems = append(problems, fmt.Sprintf("%s (%s): ", a.Name, a.Runtime)+fmt.Sprintf(format, args...))
	}
	known := map[int64]bool{}
	for _, a := range apps {
		known[a.ID] = true
	}
	for _, id := range picked {
		if !known[id] {
			return fmt.Errorf("app %d is not an app of this account", id)
		}
	}
	// Picked apps outside the moving folders bring their own folder.
	added := []ConvertCopy{}
	byDepth := append([]ConvertApp(nil), apps...) // an app folder inside another picked one is copied once
	sort.SliceStable(byDepth, func(i, j int) bool { return len(relOf(byDepth[i])) < len(relOf(byDepth[j])) })
	for _, a := range byDepth {
		rel := relOf(a)
		if !pick[a.ID] || inCopies(rel) {
			continue
		}
		first := strings.SplitN(rel, "/", 2)[0]
		_, inHome := homeRel(srcHome, a.Root)
		switch {
		case !a.Unit():
			refuse(a, "only Node.js, Python and Ruby apps can be picked; it moves with its domain")
		case (strings.HasPrefix(a.Root, "/") && !inHome) || strings.Contains(rel, "..") || rel == "." || len(rel) > 400 || !convertPathRE.MatchString(rel):
			refuse(a, "its folder %s is not a plain folder inside the home", rel)
		case first == "public_html":
			// Copied to the same path it would land inside the new account's document root.
			refuse(a, "its folder %s is inside public_html: give the app a folder of its own outside it first", rel)
		case convertReserved[first] || strings.HasPrefix(first, ".") || first == "bin":
			// ~/bin and ~/.local/bin are on the login PATH the app's unit runs with.
			refuse(a, "its folder is %s: give the app a folder of its own first", rel)
		case convertHolds(plan.Copies, rel) != "":
			refuse(a, "its folder %s holds %s, which moves: give the app a folder of its own first", rel, convertHolds(plan.Copies, rel))
		default:
			c := ConvertCopy{From: rel, To: rel}
			plan.Copies = append(plan.Copies, c)
			added = append(added, c)
		}
	}
	for _, a := range apps {
		rel := relOf(a)
		if a.Runtime == "container" { // it stays: its image and settings belong to the account
			if a.Domain != "" && domains[a.Domain] {
				refuse(a, "it serves %s: take it off that domain first", a.Domain)
			}
			continue
		}
		moving := inCopies(rel) || pick[a.ID] || (a.Domain != "" && domains[a.Domain])
		if !moving {
			continue
		}
		switch {
		case !inCopies(rel):
			if !pick[a.ID] { // a picked app's own problem is already named
				refuse(a, "it belongs to %s but lives in %s, outside the folders that move", a.Domain, rel)
			}
			continue
		case a.Status == "queued":
			refuse(a, "it is being deployed or installed: wait for that job")
			continue
		case srcHome != "" && strings.Contains(a.Command, srcHome):
			refuse(a, "its command names %s: use a path relative to the app folder first", srcHome)
			continue
		}
		a.NewRoot = convertAppRoot(a.Root, srcHome, newHome, plan.Copies)
		if a.Unit() && !convertAppRootRE.MatchString(a.NewRoot) {
			// The agent writes the folder into the unit file (apps.go appRootRE).
			refuse(a, "its new folder %s has characters an app folder cannot have", a.NewRoot)
			continue
		}
		plan.Apps = append(plan.Apps, a)
	}
	// A staying site inside a picked app's folder would lose its files.
	for _, s := range sites {
		rel, ok := homeRel(srcHome, s.Root)
		if !ok || s.Type == "redirect" {
			continue
		}
		staying := true
		for _, m := range plan.Sites {
			if m.ID == s.ID {
				staying = false
			}
		}
		for _, c := range added {
			if staying && under(rel, c.From) {
				problems = append(problems, fmt.Sprintf("%s stays with the account but its document root %s is inside %s, an app folder that moves", s.Domain, rel, c.From))
			}
		}
	}
	if len(problems) > 0 {
		return errors.New("these apps cannot move: " + strings.Join(problems, "; "))
	}
	sort.SliceStable(plan.Apps, func(i, j int) bool { return plan.Apps[i].ID < plan.Apps[j].ID })
	return nil
}

// convertHolds returns a copied folder below rel, or "". A staying app or site may hold one
// (an app in the main site's public_html): it keeps its own files.
func convertHolds(copies []ConvertCopy, rel string) string {
	for _, c := range copies {
		if under(c.From, rel) {
			return c.From
		}
	}
	return ""
}

// LoadConvertPlan reads the source account's sites and apps and plans the conversion of
// addonID; picked are the apps the administrator chose to move as well.
func LoadConvertPlan(db *sql.DB, accountID, addonID int64, srcHome, newHome string, picked []int64) (ConvertPlan, error) {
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
	plan, err := PlanConvert(srcHome, newHome, addonID, sites)
	if err != nil {
		return plan, err
	}
	apps, err := loadConvertApps(db, accountID)
	if err != nil {
		return plan, err
	}
	return plan, PlanConvertApps(&plan, srcHome, newHome, sites, apps, picked)
}

func loadConvertApps(db *sql.DB, accountID int64) ([]ConvertApp, error) {
	rows, err := db.Query("SELECT id,name,runtime,command,port,domain,status,app_root FROM app_services WHERE account_id=? ORDER BY id", accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	apps := []ConvertApp{}
	for rows.Next() {
		var a ConvertApp
		if err := rows.Scan(&a.ID, &a.Name, &a.Runtime, &a.Command, &a.Port, &a.Domain, &a.Status, &a.Root); err != nil {
			return nil, err
		}
		apps = append(apps, a)
	}
	return apps, rows.Err()
}

// convertPayload is the account.convert job's payload (api convertAddon).
type convertPayload struct {
	AccountID    int64        `json:"accountId"` // the source: the job runs in its turn
	NewAccountID int64        `json:"newAccountId"`
	SiteID       int64        `json:"siteId"`
	Databases    []int64      `json:"databases"`
	DBUsers      []string     `json:"dbUsers"`
	Apps         []int64      `json:"apps"` // picked apps outside the moving folders
	Plan         *ConvertPlan `json:"plan"`
	SwitchedAt   float64      `json:"switchedAt"` // when the Dovecot lines first switched (unix)
	MailSynced   bool         `json:"mailSynced"` // the final mail pass and its check passed
	AppsMoved    bool         `json:"appsMoved"`  // every app unit runs as the new user
	AppsDone     []int64      `json:"appsDone"`   // apps handed over: source unit gone, folder copied again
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
		if plan, err = LoadConvertPlan(w.Store.DB, p.AccountID, p.SiteID, src.home, dst.home, p.Apps); err != nil {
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
		// Files changed after this moment are what the copy may miss (documented): the check
		// below holds the copy to every file older than it.
		// shortcut: the worker's clock against the node's file times, right while otonod and
		// the agent share one server; take the time from the agent when nodes are remote.
		copyStart := float64(time.Now().UnixNano()) / 1e9
		for _, c := range plan.Copies {
			if _, err := w.Agent.Call(src.endpoint, "account.convert.copy", convertCopyCall(src, dst, "web", c.From, c.To)); err != nil {
				fail(fmt.Errorf("copy %s: %w", c.From, err))
				return
			}
			mark("copied %s to %s/%s", c.From, dst.home, c.To)
		}
		for _, d := range plan.Domains {
			res, err := w.Agent.Call(src.endpoint, "account.convert.copy", convertCopyCall(src, dst, "mail", "mail/"+d, "mail/"+d))
			if err != nil {
				fail(fmt.Errorf("copy mail of %s: %w", d, err))
				return
			}
			if copied, _ := res["copied"].(bool); copied {
				mark("copied mail of %s", d)
			}
		}
		// Integrity, before anything changes owner: a failure here leaves the source whole.
		for _, c := range plan.Copies {
			if err := w.convertVerify(src, dst, "web", c.From, c.To, copyStart); err != nil {
				fail(err)
				return
			}
		}
		for _, d := range plan.Domains {
			if err := w.convertVerify(src, dst, "mail", "mail/"+d, "mail/"+d, copyStart); err != nil {
				fail(err)
				return
			}
		}
		if err := w.convertCheckDatabases(src.endpoint, p.Databases); err != nil {
			fail(err)
			return
		}
		// Before the records move: an agent that does not know this operation yet stops it here.
		if err := w.convertReleasePostgres(src.endpoint, src.username, p.AccountID, p.Databases); err != nil {
			fail(fmt.Errorf("check the PostgreSQL databases: %w", err))
			return
		}
		mark("checked the copies against the source (files, sizes, mail, databases)")
		if err := w.convertVenvs(src, dst, plan); err != nil {
			fail(fmt.Errorf("python environments: %w", err))
			return
		}
		pipes := w.convertPipeForwarders(p.AccountID, plan.Domains)
		if err := w.convertRows(p, plan, src.home, dst.home); err != nil {
			fail(fmt.Errorf("move panel records: %w", err))
			return
		}
		mark("moved the panel records to %s", dst.username)
		for _, f := range pipes {
			step("pipe forwarder %s removed (it ran a program of %s): set it up again in the new account", f, src.username)
		}
	} else {
		if p.Plan == nil {
			fail(errors.New("the records moved but the job has no stored plan"))
			return
		}
		plan = *p.Plan
		step("records already moved: finishing")
	}
	// Domains are forwarded and calendars shared within one account only: a forward left behind
	// would give one customer's mail to the other. Here, right after the records moved, so it
	// does not last until a failed later step is repaired; a retry repeats it.
	if res, err := w.Agent.Call(src.endpoint, "mail.domainforward", map[string]any{"split": plan.Domains}); err != nil {
		fail(fmt.Errorf("end the domain forwards between the two accounts: %w", err))
		return
	} else if list, _ := res["dropped"].([]any); len(list) > 0 {
		step("domain forwards between the two accounts ended: %v", list)
	}
	if err := w.convertReleasePostgres(src.endpoint, dst.username, p.NewAccountID, p.Databases); err != nil {
		fail(fmt.Errorf("take the moved PostgreSQL databases away from %s: %w", src.username, err))
		return
	}
	if res, err := w.Agent.Call(src.endpoint, "calendar.share", map[string]any{"action": "split", "domains": plan.Domains}); err != nil {
		step("shared calendars between the two accounts could not be ended: %v", err)
	} else if n, _ := res["dropped"].(float64); n > 0 {
		step("%d calendar share(s) between the two accounts ended", int(n))
	}
	// Mail: the lines switch to the new home, then what changed in the source since the first
	// copy follows (new messages, read or flagged ones, new folders). The switch time comes
	// from the node's clock (it is compared with its file times) and is kept for a retry: a
	// copy's message touched after it is the user's change and stays. A retry that finds the
	// lines switched without a stored time passes 0: the pass then only adds.
	res, err := w.Agent.Call(src.endpoint, "account.convert.mail", map[string]any{
		"fromUser": src.username, "fromHome": src.home, "toUser": dst.username, "toHome": dst.home, "domains": plan.Domains,
	})
	if err != nil {
		fail(fmt.Errorf("switch mailboxes: %w", err))
		return
	}
	switchedAt := p.SwitchedAt
	if at, _ := res["at"].(float64); switchedAt == 0 && at > 0 {
		switchedAt = at
		if _, err := w.Store.DB.Exec("UPDATE jobs SET payload=JSON_SET(payload,'$.switchedAt',?) WHERE id=?", switchedAt, jobID); err != nil {
			fail(fmt.Errorf("store the switch time: %w", err))
			return
		}
	}
	// Once passed, a retry does not run the pass again: mail the user deleted or moved in the
	// new account since would come back from the source.
	for _, d := range plan.Domains {
		if p.MailSynced {
			break
		}
		call := convertCopyCall(src, dst, "mail", "mail/"+d, "mail/"+d)
		call["since"] = switchedAt
		res, err := w.Agent.Call(src.endpoint, "account.convert.mailsync", call)
		if err != nil {
			fail(fmt.Errorf("final mail pass of %s: %w", d, err))
			return
		}
		if n, _ := res["copied"].(float64); n > 0 {
			step("mail of %s: %d message(s) or folder(s) added since the first copy", d, int(n))
		}
		if n, _ := res["renamed"].(float64); n > 0 {
			step("mail of %s: %d message(s) took the flags they got since the first copy", d, int(n))
		}
		// Strict now: the source no longer changes. Release never runs without this.
		if err := w.convertVerify(src, dst, "mail", "mail/"+d, "mail/"+d, 0); err != nil {
			fail(err)
			return
		}
	}
	if !p.MailSynced {
		if _, err := w.Store.DB.Exec("UPDATE jobs SET payload=JSON_SET(payload,'$.mailSynced',true) WHERE id=?", jobID); err != nil {
			fail(fmt.Errorf("store the mail pass: %w", err))
			return
		}
	}
	mark("mailboxes now in %s/mail; the final pass matches the source", dst.home)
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
	if !p.AppsMoved {
		handed := func(id int64) error {
			// COALESCE: JSON_ARRAY_APPEND on a missing path gives NULL, which would wipe the payload.
			_, err := w.Store.DB.Exec("UPDATE jobs SET payload=JSON_SET(payload,'$.appsDone',JSON_ARRAY_APPEND(COALESCE(JSON_EXTRACT(payload,'$.appsDone'),JSON_ARRAY()),'$',?)) WHERE id=?", id, jobID)
			return err
		}
		if err := w.convertApps(src, dst, plan, p.AppsDone, handed, mark); err != nil {
			fail(err)
			return
		}
		// A retry after a failed release must not copy the apps again from folders moved aside.
		if _, err := w.Store.DB.Exec("UPDATE jobs SET payload=JSON_SET(payload,'$.appsMoved',true) WHERE id=?", jobID); err != nil {
			fail(fmt.Errorf("store the app switch: %w", err))
			return
		}
	}
	paths := []string{}
	for _, c := range plan.Copies {
		paths = append(paths, c.From)
	}
	for _, d := range plan.Domains {
		paths = append(paths, "mail/"+d)
	}
	res, err = w.Agent.Call(src.endpoint, "account.convert.release", map[string]any{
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
	if err := w.nameReserved(accountID); err != nil {
		return err
	}
	_, err := w.Agent.Call(dst.endpoint, "account.provision", map[string]any{
		"username": dst.username, "domain": domain, "homeDir": dst.home, "package": packageName,
		"featureListId": featureListID, "diskMb": diskMB, "bandwidthMb": bandwidthMB, "inodes": inodes, "ipAddress": ipAddress,
	})
	return err
}

func convertCopyCall(src, dst convertAccount, kind, from, to string) map[string]any {
	return map[string]any{"fromUser": src.username, "fromHome": src.home, "toUser": dst.username, "toHome": dst.home,
		"kind": kind, "fromPath": from, "toPath": to}
}

// convertPipeForwarders lists the pipe forwarders of the moved domains ("source -> |script"),
// which convertRows removes.
func (w *Worker) convertPipeForwarders(srcID int64, domains []string) []string {
	in, args := sqlIn(domains)
	rows, err := w.Store.DB.Query(`SELECT f.source,f.destination FROM mail_forwarders f JOIN mail_domains m ON m.id=f.domain_id
		WHERE m.account_id=? AND f.destination LIKE '|%' AND m.domain IN (`+in+`)`, append([]any{srcID}, args...)...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var src, dst string
		if rows.Scan(&src, &dst) == nil {
			out = append(out, src+" -> "+dst)
		}
	}
	return out
}

// convertVerify compares a copy with its source (agent account.convert.verify): every file,
// folder and link of the source must be in the copy, files with the same size; mail by
// message, whatever its flags. since > 0 skips source entries changed after that moment.
func (w *Worker) convertVerify(src, dst convertAccount, kind, from, to string, since float64) error {
	call := convertCopyCall(src, dst, kind, from, to)
	call["since"] = since
	res, err := w.Agent.Call(src.endpoint, "account.convert.verify", call)
	if err != nil {
		return fmt.Errorf("check the copy of %s: %w", from, err)
	}
	if ok, _ := res["ok"].(bool); ok {
		return nil
	}
	missing, _ := res["missing"].(float64)
	sample := []string{}
	if list, ok := res["sample"].([]any); ok {
		for _, x := range list {
			if v, ok := x.(string); ok && len(sample) < 5 {
				sample = append(sample, strconv.Quote(truncate(v, 120)))
			}
		}
	}
	return fmt.Errorf("the copy of %s does not match the source: %d entr(ies) missing or of another size (%s); retry the job", from, int(missing), strings.Join(sample, ", "))
}

// convertCheckDatabases confirms the chosen databases and their users still exist. They are
// not copied (only their rows change owner), so there is no copy to compare.
func (w *Worker) convertCheckDatabases(endpoint string, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	in := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := w.Store.DB.Query("SELECT name,engine,username FROM account_databases WHERE id IN ("+in+")", args...)
	if err != nil {
		return err
	}
	list := []map[string]any{}
	for rows.Next() {
		var name, engine, user string
		if rows.Scan(&name, &engine, &user) == nil {
			list = append(list, map[string]any{"name": name, "engine": engine, "username": user})
		}
	}
	rows.Close()
	if len(list) != len(ids) {
		return errors.New("a chosen database is no longer in the panel")
	}
	res, err := w.Agent.Call(endpoint, "account.convert.dbcheck", map[string]any{"databases": list})
	if err != nil {
		return fmt.Errorf("check the databases: %w", err)
	}
	if missing, ok := res["missing"].([]any); ok && len(missing) > 0 {
		names := []string{}
		for _, m := range missing {
			names = append(names, fmt.Sprint(m))
		}
		return fmt.Errorf("not on the server any more: %s; nothing was switched", strings.Join(names, ", "))
	}
	return nil
}

// convertReleasePostgres ends every other account's access to those of the databases that are
// PostgreSQL and this account's: after the move, the source account's query role (agent
// postgres_query.go) is still a member of their owners. A retry repeats it.
func (w *Worker) convertReleasePostgres(endpoint, username string, accountID int64, databases []int64) error {
	list := []map[string]any{}
	for _, id := range databases {
		var name, owner, engine string
		err := w.Store.DB.QueryRow("SELECT name,username,engine FROM account_databases WHERE id=? AND account_id=?", id, accountID).Scan(&name, &owner, &engine)
		if errors.Is(err, sql.ErrNoRows) {
			continue // deleted in the new account before a retry
		}
		if err != nil {
			return err
		}
		if engine == "postgres" {
			list = append(list, map[string]any{"name": name, "username": owner})
		}
	}
	if len(list) == 0 {
		return nil
	}
	_, err := w.Agent.Call(endpoint, "postgres.release", map[string]any{"username": username, "databases": list})
	return err
}

// convertVenvs points the Python virtual environments in moved Python apps at their new
// folder: pip writes the environment's absolute path into its scripts (bin/gunicorn's
// first line), which would name the old home once it is moved aside.
func (w *Worker) convertVenvs(src, dst convertAccount, plan ConvertPlan) error {
	pairs := []map[string]any{}
	for _, a := range plan.Apps {
		if a.Runtime != "python" {
			continue
		}
		from := a.Root
		if r, ok := homeRel(src.home, a.Root); ok {
			from = r
		}
		pairs = append(pairs, map[string]any{"from": strings.Trim(path.Clean(from), "/"), "to": a.NewRoot})
	}
	if len(pairs) == 0 {
		return nil
	}
	_, err := w.Agent.Call(src.endpoint, "account.convert.venv", map[string]any{"fromUser": src.username, "fromHome": src.home, "toUser": dst.username, "toHome": dst.home, "apps": pairs})
	return err
}

// convertApps moves the units of the moved Node.js, Python and Ruby apps: the source's unit
// goes (which frees the port), the new user's starts on the same port from the new folder.
// An app that ran before must still run a few seconds later, or the job stops here, before
// the source copies are moved aside.
func (w *Worker) convertApps(src, dst convertAccount, plan ConvertPlan, handedOver []int64, handed func(int64) error, mark func(string, ...any)) error {
	switched := []string{}
	failed := func(err error) error {
		if len(switched) > 0 {
			return fmt.Errorf("%w (already running as %s: %s)", err, dst.username, strings.Join(switched, ", "))
		}
		return err
	}
	status := func(endpoint, user, name string) (active, listening bool) {
		res, err := w.Agent.Call(endpoint, "app.control", map[string]any{"username": user, "name": name, "action": "status"})
		if err != nil {
			return false, false
		}
		active, _ = res["active"].(bool)
		listening, _ = res["listening"].(bool)
		return active, listening
	}
	for _, a := range plan.Apps {
		if !a.Unit() {
			continue
		}
		// A retry leaves an app already handed over alone: its new folder may hold what it
		// wrote since, or the administrator's fix.
		listened := true
		if !slices.Contains(handedOver, a.ID) {
			_, listened = status(src.endpoint, src.username, a.Name) // a worker app has no port to probe
			if _, err := w.Agent.Call(src.endpoint, "app.control", map[string]any{"username": src.username, "name": a.Name, "action": "delete"}); err != nil {
				return failed(fmt.Errorf("stop app %s of %s: %w", a.Name, src.username, err))
			}
			// The app ran until now: what it wrote since the first copy (a SQLite file,
			// uploads) follows with a second copy of its folder, made after it stopped, and
			// that copy is checked strictly (nothing writes to the source any more).
			from := a.Root
			if r, ok := homeRel(src.home, a.Root); ok {
				from = r
			}
			from = strings.Trim(path.Clean(from), "/")
			if _, err := w.Agent.Call(src.endpoint, "account.convert.copy", convertCopyCall(src, dst, "web", from, a.NewRoot)); err != nil {
				return failed(fmt.Errorf("copy app %s again: %w", a.Name, err))
			}
			if err := w.convertVerify(src, dst, "web", from, a.NewRoot, 0); err != nil {
				return failed(err)
			}
			if a.Runtime == "python" {
				one := plan
				one.Apps = []ConvertApp{a}
				if err := w.convertVenvs(src, dst, one); err != nil {
					return failed(fmt.Errorf("python environment of %s: %w", a.Name, err))
				}
			}
			if err := handed(a.ID); err != nil {
				return failed(fmt.Errorf("store the hand-over of %s: %w", a.Name, err))
			}
		}
		_, err := w.Agent.Call(dst.endpoint, "app.deploy", map[string]any{"username": dst.username, "homeDir": dst.home, "name": a.Name, "runtime": a.Runtime, "command": a.Command, "port": a.Port, "appRoot": a.NewRoot, "domain": a.Domain})
		if err != nil {
			_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error=? WHERE id=?", truncate(err.Error(), 1000), a.ID)
			if a.Status == "failed" {
				// It did not run before either: the job does not wait for it.
				mark("app %s moved to %s but does not start (it had failed before): %s", a.Name, dst.username, truncate(err.Error(), 200))
				continue
			}
			return failed(fmt.Errorf("start app %s as %s: %w", a.Name, dst.username, err))
		}
		state := "active"
		switch a.Status {
		case "stopped":
			if _, err := w.Agent.Call(dst.endpoint, "app.control", map[string]any{"username": dst.username, "name": a.Name, "action": "stop"}); err != nil {
				return failed(fmt.Errorf("stop app %s again: %w", a.Name, err))
			}
			state = "stopped"
		case "active":
			// Up: the unit active, and its port answering if it answered before, three times
			// over ~15 s: a crash shows within Restart=on-failure's first cycles, a slow start
			// gets the time.
			good := 0
			for try := 0; try < 8 && good < 3; try++ {
				time.Sleep(2 * time.Second)
				if up, listening := status(dst.endpoint, dst.username, a.Name); up && (listening || !listened) {
					good++
				} else {
					good = 0
				}
			}
			if good < 3 {
				_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error='does not stay up after the conversion' WHERE id=?", a.ID)
				return failed(fmt.Errorf("app %s does not stay up on port %d as %s (journalctl -u otono-app-%s-%s): fix it in the new account and retry the job; the source copies stay in place", a.Name, a.Port, dst.username, strings.ReplaceAll(dst.username, "_", "-"), a.Name))
			}
		default:
			state = a.Status // failed before: started, not judged
		}
		_, _ = w.Store.DB.Exec("UPDATE app_services SET status=?, last_error='' WHERE id=?", state, a.ID)
		switched = append(switched, a.Name)
		mark("app %s runs as %s on port %d (%s)", a.Name, dst.username, a.Port, state)
	}
	return nil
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
		// Pipe forwarders run a program in the source user's ~/bin as that user: left on a
		// moved domain, the source user would get the new account's mail. They go (removal
		// queued in this transaction, so it cannot be lost); the job log names them.
		if _, err := tx.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'mail.forwarder','queued',JSON_OBJECT('source',source,'destination',destination,'remove',true)
			FROM mail_forwarders WHERE destination LIKE '|%' AND domain_id IN (`+inIDs+`)`, mailIDs...); err != nil {
			return err
		}
		if _, err := tx.Exec("DELETE FROM mail_forwarders WHERE destination LIKE '|%' AND domain_id IN ("+inIDs+")", mailIDs...); err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE mailing_lists SET account_id=? WHERE domain_id IN ("+inIDs+")", append([]any{dst}, mailIDs...)...); err != nil {
			return err
		}
	}
	// Certificates of a moved domain or a name below it (www., a wildcard's base).
	if _, err := tx.Exec(`UPDATE certificates c SET c.account_id=? WHERE c.account_id=? AND EXISTS (SELECT 1 FROM sites s WHERE s.account_id=? AND s.domain IN (`+in+`)
		AND (c.domain=s.domain OR c.domain LIKE CONCAT('%.',s.domain)))`, append([]any{dst, src, dst}, args...)...); err != nil {
		return err
	}
	if _, err := tx.Exec("UPDATE certificate_requests SET account_id=? WHERE account_id=? AND domain IN ("+in+")", append([]any{dst, src}, args...)...); err != nil {
		return err
	}
	// Apps of the plan: their folder follows the copy (the units switch after the commit).
	for _, a := range plan.Apps {
		res, err := tx.Exec("UPDATE app_services SET account_id=?, app_root=? WHERE id=? AND account_id=?", dst, a.NewRoot, a.ID, src)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("app %s changed since the plan; start again", a.Name)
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

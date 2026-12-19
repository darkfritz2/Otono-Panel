// The suspended page of customers' sites (docs/WEB_SERVER.md, Standard pages).

package worker

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"otonopanel/v3/internal/webpages"
)

// jobWebPages puts the saved suspended page onto the sites of suspended accounts: payload mode
// as in pushSuspendedPage, resellerId limits it to that reseller's customers.
func (w *Worker) jobWebPages(j *job) {
	var p struct {
		Mode       string `json:"mode"`
		ResellerID int64  `json:"resellerId"`
	}
	_ = json.Unmarshal(j.raw, &p)
	if err := w.pushSuspendedPage(p.Mode, 0, p.ResellerID); err != nil {
		j.fail(err.Error())
		return
	}
	j.done()
}

// pushSuspendedPage sends the suspended page to the agents. mode all gives it to every site
// (one with no page saved for it keeps the web server's own answer), existing renews page and
// config where it is shown, files only the page. accountID and resellerID narrow it; 0: all.
func (w *Worker) pushSuspendedPage(mode string, accountID, resellerID int64) error {
	rows, err := w.Store.DB.Query(`SELECT s.domain,a.username,COALESCE(a.reseller_id,0),n.endpoint FROM sites s
		JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=s.node_id
		WHERE a.status='suspended' AND s.status<>'terminated' AND (?=0 OR a.id=?) AND (?=0 OR a.reseller_id=?) ORDER BY s.id`,
		accountID, accountID, resellerID, resellerID)
	if err != nil {
		return err
	}
	type site struct {
		domain, user, endpoint string
		reseller               int64
	}
	var sites []site
	for rows.Next() {
		var s site
		if err := rows.Scan(&s.domain, &s.user, &s.reseller, &s.endpoint); err != nil {
			rows.Close()
			return err
		}
		sites = append(sites, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	pages := map[string]webpages.Page{} // by reseller id; absent: none was saved
	seen := map[int64]bool{}
	// One call for each page: the pages of many resellers together could pass the agent's limit.
	type call struct{ endpoint, page string }
	lists := map[call][]map[string]any{}
	for _, s := range sites {
		key := strconv.FormatInt(s.reseller, 10)
		if !seen[s.reseller] {
			seen[s.reseller] = true
			p, ok, err := w.Store.WebPageFor(s.reseller, webpages.Suspended)
			if err != nil {
				return err
			}
			if !ok && mode != "all" { // it was reset: sites that show a page get the standard one
				p, ok = webpages.Page{Content: webpages.Standard(webpages.Suspended)}, true
			}
			if ok {
				pages[key] = p
			}
		}
		if _, ok := pages[key]; ok {
			c := call{s.endpoint, key}
			lists[c] = append(lists[c], map[string]any{"domain": s.domain, "account": s.user, "page": key})
		}
	}
	var errs []error
	for c, list := range lists {
		if _, err := w.Agent.Call(c.endpoint, "web.pages", map[string]any{"mode": mode, "pages": map[string]any{c.page: pages[c.page]}, "sites": list}); err != nil {
			errs = append(errs, fmt.Errorf("suspended page: %w", err))
		}
	}
	return errors.Join(errs...)
}

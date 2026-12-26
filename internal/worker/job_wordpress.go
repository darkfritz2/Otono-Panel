package worker

import (
	"strings"

	"otonopanel/v3/internal/store"
)

// wordpressSource loads what the agent needs about one WordPress site: the account, the folder
// and the PHP its domain runs on.
func (w *Worker) wordpressSource(appID int64) (payload map[string]any, endpoint string, folders []store.WebFolder, err error) {
	var accountID int64
	var root, domain, username, home string
	if err = w.Store.DB.QueryRow(`SELECT s.account_id,s.app_root,s.domain,a.username,a.home_dir,n.endpoint FROM app_services s JOIN accounts a ON a.id=s.account_id JOIN nodes n ON n.id=a.node_id
			WHERE s.id=? AND s.runtime='wordpress' AND a.status='active'`, appID).Scan(&accountID, &root, &domain, &username, &home, &endpoint); err != nil {
		return nil, "", nil, err
	}
	if folders, err = w.Store.WebFolders(accountID); err != nil {
		return nil, "", nil, err
	}
	payload = map[string]any{"username": username, "homeDir": home, "path": root, "domain": domain}
	if f, ok := store.FolderOf(folders, root); ok {
		payload["phpVersion"], payload["engine"] = f.PHPVersion, f.Engine
	}
	return payload, endpoint, folders, nil
}

// wordpressCopyTarget adds where the copy goes: its folder, the document root and PHP of its
// domain, and https when that domain has a certificate. A staging copy on the live site's own
// domain keeps the live site's http or https.
func (w *Worker) wordpressCopyTarget(payload map[string]any, folders []store.WebFolder, appID int64, clone bool) bool {
	var target, domain string
	if err := w.Store.DB.QueryRow("SELECT app_root,domain FROM app_services WHERE id=?", appID).Scan(&target, &domain); err != nil {
		return false
	}
	for _, f := range folders {
		if f.Domain != domain || (target != f.Root && !strings.HasPrefix(target, f.Root+"/")) {
			continue
		}
		if domain != payload["domain"] {
			var certificates int
			_ = w.Store.DB.QueryRow("SELECT COUNT(*) FROM certificates WHERE domain=? AND status='active' AND not_after>UTC_TIMESTAMP(3)", domain).Scan(&certificates)
			payload["scheme"] = map[bool]string{true: "https", false: "http"}[certificates > 0]
		}
		payload["action"], payload["target"], payload["domain"], payload["targetRoot"] = "staging", target, domain, f.Root
		payload["targetPhpVersion"], payload["targetEngine"], payload["clone"] = f.PHPVersion, f.Engine, clone
		return true
	}
	return false
}

// noteWordPress keeps the result of an update on the site's row: a customer sees no job errors,
// and this one comes from their own site.
func (w *Worker) noteWordPress(appID int64, message string) {
	_, _ = w.Store.DB.Exec("UPDATE app_services SET last_error=? WHERE id=?", strings.ToValidUTF8(truncate(message, 1000), ""), appID)
}

// jobWordPressExtension installs or updates one plugin or theme of a WordPress site.
func (w *Worker) jobWordPressExtension(j *job) {
	payload, endpoint, _, err := w.wordpressSource(j.payload.AppID)
	if err != nil {
		j.fail("WordPress site not found")
		return
	}
	payload["action"], payload["name"], payload["enable"] = j.payload.Kind+"-"+j.payload.Action, j.payload.Name, j.payload.Enable
	w.background(j.finish, func() {
		if _, err := w.Agent.Call(endpoint, "wordpress.site", payload); err != nil {
			w.noteWordPress(j.payload.AppID, j.payload.Name+": "+err.Error())
			j.fail(err.Error())
			return
		}
		w.noteWordPress(j.payload.AppID, "")
		j.done()
	})
}

// jobWordPressPush copies a WordPress copy (sourceAppId) over the live site (appId), or takes the
// last push over that site back (mode "undo").
func (w *Worker) jobWordPressPush(j *job) {
	sourceID := j.payload.SourceAppID
	if j.payload.Mode == "undo" {
		sourceID = j.payload.AppID
	}
	payload, endpoint, folders, err := w.wordpressSource(sourceID)
	if err != nil {
		j.fail("WordPress site not found")
		return
	}
	if j.payload.Mode != "undo" && !w.wordpressCopyTarget(payload, folders, j.payload.AppID, false) {
		w.noteWordPress(j.payload.AppID, "push: the domain of the live site is gone")
		j.fail("the domain of the live site is gone")
		return
	}
	payload["what"] = j.payload.Mode
	w.background(j.finish, func() {
		if _, err := w.Agent.Call(endpoint, "wordpress.push", payload); err != nil {
			w.noteWordPress(j.payload.AppID, "push: "+err.Error())
			j.fail(err.Error())
			return
		}
		w.noteWordPress(j.payload.AppID, "")
		j.done()
	})
}

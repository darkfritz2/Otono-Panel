// Jobs of the LiteSpeed Cache page (docs/LITESPEED.md).

package worker

import (
	"fmt"
	"strings"

	"otonopanel/v3/internal/store"
)

const lscachePlugin = "litespeed-cache" // its name on wordpress.org

// jobLSCachePurge empties the cache of the sites in siteIds, or of every site on the server
// nodeId (0: on every server).
func (w *Worker) jobLSCachePurge(j *job) {
	w.background(j.finish, func() {
		if j.payload.All {
			var endpoint string
			err := w.Store.ControlEndpoint(&endpoint)
			if j.payload.NodeID != 0 {
				err = w.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE id=? AND status<>'joining'", j.payload.NodeID).Scan(&endpoint)
			}
			if err != nil {
				j.fail(err.Error())
				return
			}
			purge := map[string]any{"action": "purge", "all": true}
			if _, err := w.Agent.Call(endpoint, "lscache", purge); err != nil {
				j.fail(err.Error())
				return
			}
			if j.payload.NodeID != 0 {
				j.done()
				return
			}
			// Not kept for a server that is away: emptying a cache later helps nobody.
			if problems := SendToOthers(w.Store, w.Agent, "lscache", purge); len(problems) > 0 {
				j.fail(strings.Join(problems, "; "))
				return
			}
			j.done()
			return
		}
		var failed []string
		for _, id := range j.payload.SiteIDs {
			var domain, cacheSite, endpoint string
			if err := w.Store.DB.QueryRow("SELECT s.domain,"+store.LSCacheSiteSQL+",n.endpoint FROM sites s JOIN nodes n ON n.id=s.node_id WHERE s.id=?", id).Scan(&domain, &cacheSite, &endpoint); err != nil {
				failed = append(failed, fmt.Sprintf("site %d: %v", id, err))
				continue
			}
			j.log.step("emptying the cache of %s", domain)
			if _, err := w.Agent.Call(endpoint, "lscache", map[string]any{"action": "purge", "domains": []string{cacheSite}}); err != nil {
				failed = append(failed, err.Error())
			}
		}
		j.finishList(len(j.payload.SiteIDs), failed)
	})
}

// jobLSCachePlugin installs and activates the LiteSpeed Cache plugin on WordPress sites of one
// account (appIds), or switches it off, one site after the other.
func (w *Worker) jobLSCachePlugin(j *job) {
	w.background(j.finish, func() {
		var failed []string
		for _, id := range j.payload.AppIDs {
			payload, endpoint, _, err := w.wordpressSource(id)
			if err != nil {
				failed = append(failed, fmt.Sprintf("WordPress site %d: not found", id))
				continue
			}
			j.log.step("%v", payload["path"])
			if err := w.lscachePluginSwitch(endpoint, payload, j.payload.Enable); err != nil {
				w.noteWordPress(id, "LiteSpeed Cache: "+err.Error())
				failed = append(failed, fmt.Sprintf("%v: %v", payload["path"], err))
				continue
			}
			w.noteWordPress(id, "")
		}
		j.finishList(len(j.payload.AppIDs), failed)
	})
}

func (w *Worker) lscachePluginSwitch(endpoint string, payload map[string]any, enable bool) error {
	payload["name"], payload["action"] = lscachePlugin, "info"
	result, err := w.Agent.Call(endpoint, "wordpress.site", payload)
	if err != nil {
		return err
	}
	installed, active := wordpressPlugin(result, lscachePlugin)
	if payload["action"] = lscachePluginAction(installed, active, enable); payload["action"] == "" {
		return nil
	}
	payload["enable"] = true // plugin-install: activate it too
	_, err = w.Agent.Call(endpoint, "wordpress.site", payload)
	return err
}

// lscachePluginAction is what a site needs, or "" when it is as asked. Only a missing plugin is
// downloaded, so the version and update settings of one that is there stay as they are.
func lscachePluginAction(installed, active, enable bool) string {
	switch {
	case enable && !installed:
		return "plugin-install"
	case enable && !active:
		return "plugin-on"
	case !enable && active:
		return "plugin-off"
	}
	return ""
}

// wordpressPlugin reads one plugin out of the answer of wordpress.site "info".
func wordpressPlugin(result map[string]any, slug string) (installed, active bool) {
	info, _ := result["info"].(map[string]any)
	plugins, _ := info["plugins"].([]any)
	for _, v := range plugins {
		if p, _ := v.(map[string]any); p["slug"] == slug {
			active, _ = p["active"].(bool)
			return true, active
		}
	}
	return false, false
}

// finishList ends a job that worked through a list: failed when something did not work.
func (j *job) finishList(total int, failed []string) {
	if len(failed) == 0 {
		j.done()
		return
	}
	// A cut inside a character would make MariaDB refuse the text, and the job would stay running.
	j.fail(strings.ToValidUTF8(truncate(fmt.Sprintf("%d of %d failed: %s", len(failed), total, strings.Join(failed, "; ")), 4000), ""))
}

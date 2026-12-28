package updatesched

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"regexp"
	"strconv"
	"time"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/notify"
	"otonopanel/v3/internal/store"
)

// The OWASP rule set: a check about every 6 hours, and an automatic update unless the
// administrator switched that off. The agent downloads, verifies and tries the rules
// (cmd/otono-agent/waf_crs_update.go).

// CRSChannel is "lts" (default: security fixes, few new rules) or "latest".
func CRSChannel(st *store.Store) string {
	if text(st, "waf.crs.channel") == "latest" {
		return "latest"
	}
	return "lts"
}

// CRSAuto says whether new versions are installed on their own (default yes).
func CRSAuto(st *store.Store) bool {
	on, ok := st.Setting("waf.crs.auto", true).(bool)
	return on || !ok
}

var crsVersionRE = regexp.MustCompile(`^(\d+)\.(\d+)\.(\d+)$`)

// crsNewer says whether b is a newer version than a; false when one is no version.
func crsNewer(a, b string) bool {
	x, y := crsVersionRE.FindStringSubmatch(a), crsVersionRE.FindStringSubmatch(b)
	if x == nil || y == nil {
		return false
	}
	for i := 1; i < 4; i++ {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return n > m
		}
	}
	return false
}

func callCRS(endpoint, action, channel string) (map[string]any, error) {
	return (agent.Client{}).Call(endpoint, "waf.crs", map[string]any{"action": action, "channel": channel})
}

// crsNode is a server that runs the panel's rule set, switched on.
type crsNode struct{ name, endpoint, version string }

// crsNodes asks every server for accounts. The distribution's package is replaced only when the
// administrator asks for it, so a server with that one is left out.
func crsNodes(db *sql.DB) ([]crsNode, error) {
	rows, err := db.Query("SELECT name,endpoint FROM nodes WHERE status NOT IN ('joining','offline') AND role NOT IN ('dns','panel') AND replaced_by IS NULL ORDER BY is_local DESC,id")
	if err != nil {
		return nil, err
	}
	var all, nodes []crsNode
	for rows.Next() {
		var n crsNode
		if err := rows.Scan(&n.name, &n.endpoint); err != nil {
			rows.Close()
			return nil, err
		}
		all = append(all, n)
	}
	rows.Close()
	for _, n := range all {
		status, err := callCRS(n.endpoint, "status", "")
		if err != nil || status["source"] != "panel" || status["enabled"] != true {
			continue
		}
		n.version, _ = status["version"].(string)
		nodes = append(nodes, n)
	}
	return nodes, rows.Err()
}

// CheckCRS asks for the newest version of the chosen channel and records the answer.
func CheckCRS(db *sql.DB) (map[string]any, error) {
	st := &store.Store{DB: db}
	channel := CRSChannel(st)
	var endpoint string
	if nodes, err := crsNodes(db); err != nil {
		return nil, err
	} else if len(nodes) > 0 { // the newer line is told from the version in use
		endpoint = nodes[0].endpoint
	} else if err := st.ControlEndpoint(&endpoint); err != nil {
		return nil, err
	}
	status, err := callCRS(endpoint, "check", channel)
	latest, _ := status["latest"].(string)
	if err == nil && latest == "" {
		err = errors.New("the agent named no version")
	}
	if err != nil {
		_ = st.SetSetting("waf.crs.checkError", err.Error())
		return nil, err
	}
	_ = st.SetSetting("waf.crs.checkError", "")
	_ = st.SetSetting("waf.crs.checkedAt", time.Now().UTC().Format(time.RFC3339))
	_ = st.SetSetting("waf.crs.latest", map[string]any{"channel": channel, "version": latest, "newLine": status["newLine"]})
	return status, nil
}

// LatestCRS is what the last check found for the channel in use: the version to install, and a
// newer LTS line when there is one ("" when none).
func LatestCRS(st *store.Store) (version, newLine string) {
	latest, _ := st.Setting("waf.crs.latest", map[string]any{}).(map[string]any)
	if latest["channel"] != CRSChannel(st) {
		return "", ""
	}
	version, _ = latest["version"].(string)
	newLine, _ = latest["newLine"].(string)
	return version, newLine
}

// crsTick checks for a newer rule set when it is time, and installs it.
func crsTick(db *sql.DB) {
	st := &store.Store{DB: db}
	if next, err := time.Parse(time.RFC3339, text(st, "waf.crs.next")); err == nil && time.Now().Before(next) {
		return
	}
	again := func(after time.Duration) {
		_ = st.SetSetting("waf.crs.next", time.Now().UTC().Add(after).Format(time.RFC3339))
	}
	// 5 to 7 hours, so that servers do not all ask at the same minute.
	again(5*time.Hour + time.Duration(rand.Intn(7200))*time.Second)
	nodes, err := crsNodes(db)
	if err != nil || len(nodes) == 0 {
		return
	}
	status, err := CheckCRS(db)
	if err != nil {
		log.Printf("OWASP rule set check: %v", err)
		again(time.Hour) // GitHub limits requests per address, and an address may be shared
		return
	}
	latest, _ := status["latest"].(string)
	newLine, _ := status["newLine"].(string)
	if crsNewer(nodes[0].version, newLine) {
		crsTell(st, "waf.crs.lineNotified", newLine, "OWASP rule set: a new long-term line is available",
			fmt.Sprintf("Installed: %s. New line: %s. Its new rules may refuse visitors, so it is not installed on its own: move to it under Security > OWASP rule set.", nodes[0].version, newLine))
	}
	for _, n := range nodes { // one after the other: a bad version must not reach them all at once
		if crsNewer(n.version, latest) && !crsUpdateNode(st, n, latest) {
			return
		}
	}
}

// crsUpdateNode brings one server to the newest version, or tells the administrator of it.
func crsUpdateNode(st *store.Store, n crsNode, latest string) bool {
	if !CRSAuto(st) {
		crsTell(st, "waf.crs.notified", latest, "OWASP rule set "+latest+" is available",
			fmt.Sprintf("Installed on %s: %s. Update it under Security > OWASP rule set.", n.name, n.version))
		return false
	}
	done, err := callCRS(n.endpoint, "update", CRSChannel(st))
	if err != nil {
		log.Printf("OWASP rule set update to %s on %s: %v", latest, n.name, err)
		_ = st.SetSetting("waf.crs.checkError", "update to "+latest+" on "+n.name+": "+err.Error())
		_ = st.Audit(0, "system", "security.crs.update_failed", "server", "modsecurity", map[string]any{"server": n.name, "from": n.version, "to": latest, "error": err.Error()})
		crsTell(st, "waf.crs.failed", latest, "OWASP rule set "+latest+" was not installed", fmt.Sprintf("%s stays in use on %s. %v", n.version, n.name, err))
		return false
	}
	_ = st.Audit(0, "system", "security.crs.update", "server", "modsecurity", map[string]any{"server": n.name, "from": n.version, "to": done["version"]})
	notify.Admin(st.DB, "waf_rules", fmt.Sprintf("OWASP rule set updated to %v on %s", done["version"], n.name),
		fmt.Sprintf("It was %s. If visitors are refused by mistake, go back under Security > OWASP rule set.", n.version))
	return true
}

// crsTell sends one message per version, not one per check.
func crsTell(st *store.Store, key, version, subject, message string) {
	if text(st, key) == version {
		return
	}
	_ = st.SetSetting(key, version)
	notify.Admin(st.DB, "waf_rules", subject, message)
}

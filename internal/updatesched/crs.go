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

func callCRS(db *sql.DB, action, channel string) (map[string]any, error) {
	var endpoint string
	if err := db.QueryRow("SELECT endpoint FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
		return nil, fmt.Errorf("local node: %w", err)
	}
	return (agent.Client{}).Call(endpoint, "waf.crs", map[string]any{"action": action, "channel": channel})
}

// CheckCRS asks for the newest version of the chosen channel and records the answer.
func CheckCRS(db *sql.DB) (map[string]any, error) {
	st := &store.Store{DB: db}
	channel := CRSChannel(st)
	status, err := callCRS(db, "check", channel)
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
	// The distribution's package is replaced only when the administrator asks for it.
	status, err := callCRS(db, "status", "")
	if err != nil || status["source"] != "panel" || status["enabled"] != true {
		return
	}
	if status, err = CheckCRS(db); err != nil {
		log.Printf("OWASP rule set check: %v", err)
		again(time.Hour) // GitHub limits requests per address, and an address may be shared
		return
	}
	current, _ := status["version"].(string)
	latest, _ := status["latest"].(string)
	newLine, _ := status["newLine"].(string)
	channel := CRSChannel(st)
	if crsNewer(current, newLine) {
		crsTell(st, "waf.crs.lineNotified", newLine, "OWASP rule set: a new long-term line is available",
			fmt.Sprintf("Installed: %s. New line: %s. Its new rules may refuse visitors, so it is not installed on its own: move to it under Security > OWASP rule set.", current, newLine))
	}
	if !crsNewer(current, latest) {
		return
	}
	if !CRSAuto(st) {
		crsTell(st, "waf.crs.notified", latest, "OWASP rule set "+latest+" is available",
			fmt.Sprintf("Installed: %s. Update it under Security > OWASP rule set.", current))
		return
	}
	done, err := callCRS(db, "update", channel)
	if err != nil {
		log.Printf("OWASP rule set update to %s: %v", latest, err)
		_ = st.SetSetting("waf.crs.checkError", "update to "+latest+": "+err.Error())
		_ = st.Audit(0, "system", "security.crs.update_failed", "server", "modsecurity", map[string]any{"from": current, "to": latest, "error": err.Error()})
		crsTell(st, "waf.crs.failed", latest, "OWASP rule set "+latest+" was not installed", fmt.Sprintf("%s stays in use. %v", current, err))
		return
	}
	_ = st.Audit(0, "system", "security.crs.update", "server", "modsecurity", map[string]any{"from": current, "to": done["version"]})
	notify.Admin(db, "waf_rules", fmt.Sprintf("OWASP rule set updated to %v", done["version"]),
		fmt.Sprintf("It was %s. If visitors are refused by mistake, go back under Security > OWASP rule set.", current))
}

// crsTell sends one message per version, not one per check.
func crsTell(st *store.Store, key, version, subject, message string) {
	if text(st, key) == version {
		return
	}
	_ = st.SetSetting(key, version)
	notify.Admin(st.DB, "waf_rules", subject, message)
}

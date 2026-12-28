// Settings that apply to every server (docs/REMOTE_NODES.md). The panel's own server gets a
// change first; the others follow, and the change is kept for servers that are away or join
// later.

package worker

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/phprt"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// everyServerWait is how long a command waits for the other servers; a slower one finishes on
// its own and is named as still working. saveWait is that for a kept setting: short, because a
// server that has just gone away still counts as online for three minutes (api.nodeMisses), every
// save would wait this long for it, and it gets the value again when it is back. A command is not
// sent again, and a job that fails on "still working" (the cache purge) needs the long one.
var everyServerWait, saveWait = 25 * time.Second, 8 * time.Second

type settingsNode struct {
	id                             int64
	name, endpoint, stack, phpList string
	local                          bool
}

// takes reports whether a server has what a setting is about: a PHP version, or NGINX.
func (n settingsNode) takes(op string, payload map[string]any) bool {
	if n.local { // its web stack and PHP versions are not in its row; the caller asked it already
		return true
	}
	switch op {
	case "php.configure", "php.extension", "php.fpm.global":
		handler, _ := payload["handler"].(string)
		if handler == "" {
			handler = phprt.FPM
		}
		return slices.Contains(strings.Split(n.phpList, ","), fmt.Sprint(payload["version"])+"/"+handler)
	case "nginx.settings":
		return n.stack == "nginx_apache"
	}
	return true
}

func otherServers(st *store.Store, where string, args ...any) ([]settingsNode, error) {
	return settingsNodes(st, "is_local=0 AND ("+where+")", args...)
}

// settingsNodes are the servers for accounts, the panel's own included. A server replaced as lost is
// not one of them, also when it answers again: it gets nothing until it is taken back.
func settingsNodes(st *store.Store, where string, args ...any) ([]settingsNode, error) {
	rows, err := st.DB.Query("SELECT id,name,endpoint,web_stack,php_runtimes,is_local FROM nodes WHERE role<>'dns' AND replaced_by IS NULL AND ("+where+") ORDER BY id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var nodes []settingsNode
	for rows.Next() {
		var n settingsNode
		if err := rows.Scan(&n.id, &n.name, &n.endpoint, &n.stack, &n.phpList, &n.local); err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
	}
	return nodes, rows.Err()
}

// ToOtherServers keeps a setting the panel's own server has just taken and sends it to the
// servers that are online. name says which setting it is: a later save of the same name
// replaces it. It returns what to tell the administrator, one line per server that did not
// take it (nil when all did, or there is only one server).
func ToOtherServers(st *store.Store, a agent.Client, name, op string, payload map[string]any) []string {
	kept, err := KeepSettingFor(st, name, op, payload)
	problems := SendKept(st, a, name, op, kept)
	if err != nil {
		// The servers that answer have it; one that is away or joins later would never get it.
		problems = append(problems, NotKept(err))
	}
	return problems
}

// NotKept is what a save says when the panel could not keep a value that servers have taken.
func NotKept(err error) string {
	return "The panel could not keep this setting for servers that are away or join later (" + err.Error() + "): save it again"
}

// KeepFirst keeps a common setting before any server is asked, so that a panel that stops halfway
// leaves a value the Servers page shows as not confirmed, not one that only the first server has.
// It returns what the other servers need (SendKept), and undo for when the first server refuses:
// the earlier value comes back with its time, so no server shows as waiting for it.
func KeepFirst(st *store.Store, name, op string, payload map[string]any) (kept map[string]any, undo func(), err error) {
	var oldOp, oldRaw string
	var oldAt time.Time
	had := true
	if err := st.DB.QueryRow("SELECT op,payload,updated_at FROM node_settings WHERE name=?", name).Scan(&oldOp, &oldRaw, &oldAt); errors.Is(err, sql.ErrNoRows) {
		had = false
	} else if err != nil {
		return nil, nil, err
	}
	if kept, err = KeepSettingFor(st, name, op, payload); err != nil {
		return nil, nil, err
	}
	mine, err := savedAt(st, name)
	if err != nil {
		return nil, nil, err
	}
	return kept, func() {
		// Only while the value is still this save's: a second save of the same setting meanwhile stays.
		var err error
		if had {
			_, err = st.DB.Exec("UPDATE node_settings SET op=?,payload=?,updated_at=? WHERE name=? AND updated_at=?", oldOp, oldRaw, oldAt, name, mine)
		} else {
			_, err = st.DB.Exec("DELETE FROM node_settings WHERE name=? AND updated_at=?", name, mine)
		}
		if err != nil {
			log.Printf("setting %s: the value no server took is still kept: %v", name, err)
		}
	}, nil
}

// SendKept sends a kept setting (KeepFirst, KeepSettingFor) to the other servers, once the first
// one took it: the one SettingServer named to the caller.
func SendKept(st *store.Store, a agent.Client, name, op string, kept map[string]any) []string {
	if first, _, err := SettingServer(st, name, op, kept); err == nil {
		NoteFirst(st, first, name, op)
	}
	return sendToOthers(saveWait, st, a, op, kept, name)
}

// keptWhenOmitted: the fields a save may leave out (an empty relay password counts as that).
var keptWhenOmitted = map[string][]string{
	"mail.relay":      {"password"},
	"mail.smtpchecks": {"tlsAuthOnly", "srs", "outgoingSpamScan", "autoHold", "allowOtherSenders"},
	"mail.scanners":   {"spam", "antivirus"},
	// The isolation page changes one of the two at a time.
	"security.isolation": {"hidepid", "tmp"},
	"server.time.set":    {"timezone", "servers"},
}

// doneOnce: the fields that are an action, not a value to send again to a server that was away.
var doneOnce = map[string][]string{"security.isolation": {"homes"}, "server.time.set": {"syncNow"}}

// OnlyAction reports whether a save changes nothing that is kept: it only does something once.
func OnlyAction(op string, payload map[string]any) bool {
	actions := doneOnce[op]
	for key := range payload {
		if !slices.Contains(actions, key) {
			return false
		}
	}
	return len(actions) > 0
}

// KeepSetting stores a setting for servers that are away or join later, and returns the
// payload another server needs.
func KeepSetting(st *store.Store, name, op string, payload map[string]any) map[string]any {
	payload, err := KeepSettingFor(st, name, op, payload)
	if err != nil {
		log.Printf("setting %s for the other servers: %v", name, err)
	}
	return payload
}

// KeepSettingFor is KeepSetting for a caller that tells the administrator when it was not kept.
func KeepSettingFor(st *store.Store, name, op string, payload map[string]any) (map[string]any, error) {
	payload = maps.Clone(payload)
	// What a save leaves out means "as it was", which another server cannot know.
	if _, earlier, err := loadSetting(st, name); err == nil {
		fillOmitted(op, payload, earlier)
	}
	return payload, keepSetting(st, name, op, payload)
}

// fillOmitted takes the fields a save may leave out from the earlier value.
func fillOmitted(op string, payload, earlier map[string]any) {
	for _, key := range keptWhenOmitted[op] {
		if v, sent := payload[key]; (!sent || v == "") && earlier[key] != nil {
			payload[key] = earlier[key]
		}
	}
}

// SendToOthers sends a setting to the servers that are online. names are the kept settings it
// carries, for what each server did with it (none for a command); a server with its own value of
// a setting is left out. Several names are the Postfix settings, whose own values are left out
// one by one.
func SendToOthers(st *store.Store, a agent.Client, op string, payload map[string]any, names ...string) []string {
	return sendToOthers(everyServerWait, st, a, op, payload, names...)
}

func sendToOthers(wait time.Duration, st *store.Store, a agent.Client, op string, payload map[string]any, names ...string) []string {
	nodes, err := otherServers(st, "status='online'")
	if err != nil {
		return []string{"The other servers could not be read: " + err.Error()}
	}
	type answer struct {
		name string
		err  error
	}
	answers := make(chan answer, len(nodes))
	waiting := map[string]bool{}
	var first string // the server that has just taken it: not the panel's own when that lacks the service
	if len(names) == 0 {
		_ = st.SettingEndpoint(op, payload, &first)
	} else if _, endpoint, err := SettingServer(st, names[0], op, payload); err == nil {
		first = endpoint
	}
	saved := map[string]time.Time{}
	for _, name := range names {
		saved[name], _ = savedAt(st, name)
	}
	for _, n := range nodes {
		if n.endpoint == first || !n.takes(op, payload) {
			continue
		}
		mine, payload := names, payload
		if op == "config.postfix" {
			mine, payload = postfixFor(st, n.id, payload)
		} else if len(names) > 0 && HasOwn(st, n.id, names[0]) {
			mine = nil
		}
		if len(names) > 0 && len(mine) == 0 {
			continue
		}
		waiting[n.name] = true
		go func() {
			_, err := a.Call(n.endpoint, op, payload)
			for _, name := range mine {
				noteSetting(st, n.id, name, op, saved[name], err)
			}
			if err != nil {
				log.Printf("%s on the server %s: %v", op, n.name, err)
			}
			answers <- answer{n.name, err}
		}()
	}
	var problems []string
	timeout := time.After(wait)
	for len(waiting) > 0 {
		select {
		case got := <-answers:
			delete(waiting, got.name)
			if got.err != nil {
				problems = append(problems, got.name+": "+got.err.Error())
			}
		case <-timeout:
			for name := range waiting {
				problems = append(problems, name+": still working on it")
			}
			waiting = nil
		}
	}
	slices.Sort(problems)
	return problems
}

// PostfixName is the name one Postfix setting is kept under.
func PostfixName(key string) string { return "config.postfix:" + key }

// postfixFor leaves out the Postfix settings a server has its own value of.
func postfixFor(st *store.Store, nodeID int64, payload map[string]any) (names []string, left map[string]any) {
	settings, _ := payload["settings"].(map[string]any)
	mine := map[string]any{}
	for key, value := range settings {
		if name := PostfixName(key); !HasOwn(st, nodeID, name) {
			mine[key] = value
			names = append(names, name)
		}
	}
	return names, map[string]any{"action": payload["action"], "settings": mine}
}

// toOtherServers is ToOtherServers for a job: a server that did not take the setting is named
// in the job's log, and gets it again when it comes back.
func (w *Worker) toOtherServers(j *job, name, op string, payload map[string]any) {
	for _, problem := range ToOtherServers(w.Store, w.Agent, name, op, payload) {
		j.log.agentLines([]string{"Not on every server: " + problem}, -1)
	}
}

func keepSetting(st *store.Store, name, op string, payload map[string]any) error {
	raw, err := sealSetting(op, payload)
	if err != nil {
		return err
	}
	_, err = st.DB.Exec(`INSERT INTO node_settings(name,op,payload) VALUES (?,?,?)
		ON DUPLICATE KEY UPDATE op=VALUES(op),payload=VALUES(payload),updated_at=UTC_TIMESTAMP(3)`, name, op, raw)
	return err
}

func sealSetting(op string, payload map[string]any) (string, error) {
	payload = maps.Clone(payload)
	for _, key := range doneOnce[op] {
		delete(payload, key)
	}
	if !security.TOTPKeyLoaded() && payload["password"] != nil { // it would lie in the database in clear
		delete(payload, "password")
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return security.SealNodeKey(string(raw)), nil
}

func loadSetting(st *store.Store, name string) (op string, payload map[string]any, err error) {
	var sealed string
	if err = st.DB.QueryRow("SELECT op,payload FROM node_settings WHERE name=?", name).Scan(&op, &sealed); err != nil {
		return "", nil, err
	}
	raw, err := security.OpenNodeKey(sealed)
	if err != nil {
		return "", nil, err
	}
	return op, payload, json.Unmarshal([]byte(raw), &payload)
}

// seedSettings keeps the settings the panel's own server has now and that were never saved
// since they are kept (migration 113), so that the first server to join gets them too. It
// returns what cannot be read back, for the administrator.
func seedSettings(st *store.Store, a agent.Client) (notes []string) {
	kept := func(name string) bool {
		var n int
		_ = st.DB.QueryRow("SELECT COUNT(*) FROM node_settings WHERE name=?", name).Scan(&n)
		return n > 0
	}
	var endpoint string
	if err := st.ControlEndpoint(&endpoint); err != nil {
		return []string{err.Error()}
	}
	panelOnly := st.PanelOnly()
	read := func(op, action string, fields ...string) map[string]any {
		if kept(op) || panelOnly && store.NeedsHosting(op, nil) {
			return nil
		}
		now, err := a.Call(endpoint, op, map[string]any{"action": action})
		if err != nil {
			notes = append(notes, "The panel's own "+op+" could not be read: "+err.Error())
			return nil
		}
		payload := map[string]any{}
		for _, field := range fields {
			if v, ok := now[field]; ok {
				payload[field] = v
			}
		}
		return payload
	}
	// Without tlsAuthOnly: nobody chose the value an older panel has (off), and it would undo what
	// install.sh turns on for a new server.
	for op, fields := range map[string][]string{
		"logs.retention": {"period", "rotate", "compress"},
		"mail.country":   {"refuse", "junk", "allow"},
		"mail.smtpchecks": {"greylisting", "rbls", "archive", "sendLimitPerHour", "spamRcptPerHour", "heloChecks",
			"slowFailures", "maxRecipients", "rejectHostname", "srs", "outgoingSpamScan", "autoHold", "allowOtherSenders"},
	} {
		if payload := read(op, "status", fields...); len(payload) > 0 {
			payload["action"] = "save"
			KeepSetting(st, op, op, payload)
		}
	}
	if stack, _ := st.Setting("web.stack", "").(string); stack == "nginx_apache" {
		if payload := read("nginx.settings", "get", "values", "serverTokens"); len(payload) > 0 {
			payload["action"] = "set"
			KeepSetting(st, "nginx.settings", "nginx.settings", payload)
		}
	}
	if payload := read("mail.scanners", "status", "spam", "antivirus"); len(payload) > 0 {
		set, anyOn := map[string]any{"action": "set"}, false
		for name, v := range payload {
			scanner, _ := v.(map[string]any)
			on := scanner["enabled"] == true
			set[name], anyOn = on, anyOn || on
		}
		// Both off is also what a server with MailScanner says; that one is switched on for
		// each server, so the new server must not lose its scanners over it.
		if anyOn {
			KeepSetting(st, "mail.scanners", "mail.scanners", set)
		}
	}
	if rules, _ := st.Setting("security.hostaccess.rules", nil).([]any); len(rules) > 0 && !kept("security.hostaccess") {
		KeepSetting(st, "security.hostaccess", "security.hostaccess", map[string]any{"rules": rules})
	}
	if !kept("ftp.settings") {
		var clients, perIP, low, high, banner string
		var tls bool
		if st.DB.QueryRow("SELECT max_clients,max_per_ip,passive_min,passive_max,banner,require_tls FROM ftp_settings WHERE id=1").Scan(&clients, &perIP, &low, &high, &banner, &tls) == nil {
			mode := "optional"
			if tls {
				mode = "required"
			}
			KeepSetting(st, "ftp.settings", "ftp.settings", map[string]any{"maxClients": clients, "maxPerIP": perIP, "passiveMin": low, "passiveMax": high, "banner": banner, "tls": mode})
		}
	}
	versions := []string{}
	if panelOnly { // what the panel's own PHP has is not meant for sites
	} else if rows, err := st.DB.Query("SELECT version FROM php_versions WHERE handler='fpm' ORDER BY version"); err == nil {
		for rows.Next() {
			var version string
			if rows.Scan(&version) == nil && !kept("php.fpm.global:"+version) {
				versions = append(versions, version)
			}
		}
		rows.Close()
	}
	for _, version := range versions {
		now, err := a.Call(endpoint, "php.fpm.global", map[string]any{"version": version})
		if err != nil {
			notes = append(notes, "The panel's own PHP-FPM settings of "+version+" could not be read: "+err.Error())
		} else if settings, _ := now["settings"].(map[string]any); len(settings) > 0 {
			KeepSetting(st, "php.fpm.global:"+version, "php.fpm.global", map[string]any{"version": version, "action": "write", "settings": settings})
		}
	}
	// These two cannot be told from what the installer set: named when the audit log knows a change.
	for op, page := range map[string]string{"config.postfix": "Postfix settings", "php.extension": "PHP extensions"} {
		var changed, records int
		_ = st.DB.QueryRow("SELECT COUNT(*) FROM audit_logs WHERE action=?", op).Scan(&changed)
		_ = st.DB.QueryRow("SELECT COUNT(*) FROM node_settings WHERE op=?", op).Scan(&records)
		if changed > 0 && records == 0 {
			notes = append(notes, page+" changed before the panel kept them for new servers are not on this one: save them once more")
		}
	}
	if !kept("mail.relay") {
		if relay, err := a.Call(endpoint, "mail.relay", map[string]any{"action": "status"}); err == nil && relay["enabled"] == true {
			notes = append(notes, "The mail relay is not on the new server: enter its password and save it once more under Mail server settings")
		}
	}
	return notes
}

// replaying keeps two replays from running on one server at a time.
var replaying sync.Map

// ReplaySettings sends a server every kept setting, or its own value, oldest first. One it refuses is logged
// and does not stop the others.
func ReplaySettings(st *store.Store, a agent.Client, nodeID int64) (problems []string) {
	if _, busy := replaying.LoadOrStore(nodeID, true); busy {
		return nil
	}
	defer replaying.Delete(nodeID)
	nodes, err := otherServers(st, "id=?", nodeID)
	if err != nil || len(nodes) == 0 {
		return nil
	}
	names := []string{}
	rows, err := st.DB.Query(`SELECT name FROM (SELECT name,updated_at AS saved FROM node_settings
		UNION ALL SELECT name,saved_at FROM node_setting_servers WHERE node_id=? AND payload<>'') k GROUP BY name ORDER BY MIN(saved),name`, nodeID)
	if err != nil {
		log.Printf("settings for the server %s: %v", nodes[0].name, err)
		return []string{"The settings could not be read: " + err.Error()}
	}
	for rows.Next() {
		var name string
		if rows.Scan(&name) == nil {
			names = append(names, name)
		}
	}
	rows.Close()
	for _, name := range names {
		if err := sendKept(st, a, nodes[0], name); err != nil {
			log.Printf("setting %s on the server %s: %v", name, nodes[0].name, err)
			problems = append(problems, "Not taken by this server: "+name+": "+err.Error())
		}
	}
	// The backup engine is installed when it is chosen, which was before this server came.
	var engine string
	if st.DB.QueryRow("SELECT engine FROM backup_settings WHERE id=1").Scan(&engine) == nil && engine == "restic" {
		if _, err := a.Call(nodes[0].endpoint, "backup.engine", map[string]any{"engine": engine}); err != nil {
			log.Printf("backup engine on the server %s: %v", nodes[0].name, err)
			problems = append(problems, "Backups of this server's accounts fail until restic is installed: "+err.Error())
		}
	}
	return problems
}

// AddPHPVersion lists a runtime on the PHP versions page, with the settings of the system's PHP. It
// reports whether the runtime was new there.
func AddPHPVersion(st *store.Store, version, handler string) bool {
	rt, err := phprt.Get(version, handler)
	if err != nil {
		return false
	}
	res, err := st.DB.Exec(`INSERT IGNORE INTO php_versions(version,handler,fpm_binary,fpm_service,ini_path,extensions,ini,is_default)
		VALUES (?,?,?,?,?,'[]',COALESCE((SELECT ini FROM php_versions p WHERE p.version=? AND p.handler='fpm'),'{}'),0)`,
		version, handler, rt.Binary, rt.Service, rt.INIPath(), phprt.SystemVersion)
	if err != nil {
		return false
	}
	added, _ := res.RowsAffected()
	return added == 1
}

// StoreNodePHP stores which PHP runtimes a php.stack status names. With a panel's server for the
// panel only, the PHP versions page lists what the servers for accounts have.
func StoreNodePHP(st *store.Store, nodeID int64, status map[string]any) {
	installed, ok := status["installed"].([]any)
	if !ok {
		return
	}
	runtimes, list := []string{}, st.PanelOnly()
	for _, item := range installed {
		m, _ := item.(map[string]any)
		version, _ := m["version"].(string)
		handler, _ := m["handler"].(string)
		if version != "" && handler != "" {
			runtimes = append(runtimes, version+"/"+handler)
			if list {
				AddPHPVersion(st, version, handler)
			}
		}
	}
	_, _ = st.DB.Exec("UPDATE nodes SET php_runtimes=? WHERE id=?", strings.Join(runtimes, ","), nodeID)
}

// ConfigureNodePHP gives a runtime on a server the php.ini settings the panel shows for that
// version. LiteSpeed's build gets those of PHP-FPM when the panel's own server has no such build.
func ConfigureNodePHP(st *store.Store, a agent.Client, endpoint, version, handler string) error {
	var node int64
	_ = st.DB.QueryRow("SELECT id FROM nodes WHERE endpoint=?", endpoint).Scan(&node)
	if own, ok, err := OwnValue(st, node, "php.configure:"+version+"/"+handler); err != nil {
		return err
	} else if ok {
		_, err := a.Call(endpoint, "php.configure", own)
		return err
	}
	var raw []byte
	var from string
	found := st.DB.QueryRow("SELECT ini,handler FROM php_versions WHERE version=? AND handler IN (?,'fpm') ORDER BY handler=? DESC LIMIT 1", version, handler, handler).Scan(&raw, &from) == nil
	if from != handler { // this server's own PHP-FPM settings before the common ones
		if own, ok, err := OwnValue(st, node, "php.configure:"+version+"/"+phprt.FPM); err != nil {
			return err
		} else if ok {
			own["handler"] = handler
			_, err := a.Call(endpoint, "php.configure", own)
			return err
		}
	}
	if !found {
		return nil // the panel's own server does not have it: the runtime's defaults
	}
	var ini map[string]any
	if json.Unmarshal(raw, &ini) != nil || len(ini) == 0 {
		return nil
	}
	_, err := a.Call(endpoint, "php.configure", map[string]any{"version": version, "handler": handler, "ini": ini})
	return err
}

// likeTheOthers gives a server that has just joined what the others got by an action, not by a
// setting: the country database (the mail rules by country need it) and the OWASP rule set.
func (w *Worker) likeTheOthers(j *job, n settingsNode) {
	if last, _ := w.Store.Setting("geoip.last_update", "").(string); last != "" {
		if _, err := w.Agent.Call(n.endpoint, "geoip.update", map[string]any{}); err != nil {
			j.log.agentLines([]string{"Country database: " + err.Error()}, -1)
		}
	}
	if on, _ := w.Store.Setting(store.CommonCRSKey, false).(bool); on {
		channel, _ := w.Store.Setting("waf.crs.channel", "").(string)
		if _, err := w.Agent.Call(n.endpoint, "waf.crs", map[string]any{"action": "install", "channel": channel}); err != nil {
			j.log.agentLines([]string{"ModSecurity and its rules: " + err.Error()}, -1)
		} else if err := QueueWAFSites(w.Store, n.id); err != nil {
			j.log.agentLines([]string{"ModSecurity for the sites here: " + err.Error()}, -1)
		}
	}
}

// commonStack gives a server that has just joined the web server chosen for all of them. One
// that has sites already (it joined before) is switched by the administrator only.
func (w *Worker) commonStack(j *job, n settingsNode) {
	common, _ := w.Store.Setting(store.CommonStackKey, "").(string)
	if common == "" {
		return
	}
	var stack string
	var sites, busy int
	err := w.Store.DB.QueryRow(`SELECT web_stack,(SELECT COUNT(*) FROM sites WHERE node_id=n.id),
		(SELECT COUNT(*) FROM jobs WHERE type='web.stack' AND status IN ('queued','running')) FROM nodes n WHERE id=?`, n.id).Scan(&stack, &sites, &busy)
	if err == nil && sites == 0 && busy == 0 && stack != common {
		err = queueStack(w.Store, common, n.id, nil, false)
	}
	if err != nil {
		j.log.agentLines([]string{"The web server chosen for all servers was not set here: " + err.Error()}, -1)
	} else if busy > 0 && stack != common {
		j.log.agentLines([]string{"Another web server switch is running: choose this server's web server under Server configuration"}, -1)
	}
}

// jobNodePHP makes a server that has just joined like the panel's own: its PHP-FPM versions,
// so that an account can be placed there with any version the panel offers, and its settings.
func (w *Worker) jobNodePHP(j *job) {
	nodes, err := otherServers(w.Store, "id=?", j.payload.NodeID)
	if err != nil || len(nodes) == 0 {
		j.fail("this server is not in the panel any more")
		return
	}
	n := nodes[0]
	w.background(j.finish, func() {
		// Kept first and sent whatever happens to PHP: a server that fails here still gets them,
		// now or when it next comes back.
		j.log.agentLines(seedSettings(w.Store, w.Agent), -1)
		rows, err := w.Store.DB.Query("SELECT version FROM php_versions WHERE handler='fpm' ORDER BY version")
		if err != nil {
			j.fail(err.Error())
			return
		}
		versions := []string{}
		for rows.Next() {
			var v string
			if rows.Scan(&v) == nil {
				versions = append(versions, v)
			}
		}
		rows.Close()
		status, err := w.Agent.Call(n.endpoint, "php.stack", map[string]any{"action": "status"})
		if err != nil {
			j.log.agentLines(ReplaySettings(w.Store, w.Agent, n.id), -1)
			j.fail(err.Error())
			return
		}
		StoreNodePHP(w.Store, n.id, status)
		has := func(version string) bool {
			var list string
			_ = w.Store.DB.QueryRow("SELECT php_runtimes FROM nodes WHERE id=?", n.id).Scan(&list)
			return slices.Contains(strings.Split(list, ","), version+"/"+phprt.FPM)
		}
		remi, _ := status["remi"].(bool)
		var problems []string
		for _, version := range versions {
			if has(version) {
				continue
			}
			if !remi && version != phprt.SystemVersion {
				if _, err := w.Agent.Call(n.endpoint, "php.stack", map[string]any{"action": "enable-remi"}); err != nil {
					problems = append(problems, "Remi repository: "+err.Error())
					break
				}
				remi = true
			}
			if _, err := w.Agent.Call(n.endpoint, "php.stack", map[string]any{"action": "install", "version": version, "handler": phprt.FPM}); err != nil {
				problems = append(problems, "PHP "+version+": "+err.Error())
			}
		}
		if status, err := w.Agent.Call(n.endpoint, "php.stack", map[string]any{"action": "status"}); err == nil {
			StoreNodePHP(w.Store, n.id, status)
		}
		for _, version := range versions { // also those the installer brought
			if !has(version) {
				continue
			}
			if err := ConfigureNodePHP(w.Store, w.Agent, n.endpoint, version, phprt.FPM); err != nil {
				problems = append(problems, "settings of PHP "+version+": "+err.Error())
			}
		}
		w.likeTheOthers(j, n)
		j.log.agentLines(ReplaySettings(w.Store, w.Agent, n.id), -1)
		QueueServerCertificates(w.Store, w.Agent, "id=?", n.id)
		w.commonStack(j, n)
		if len(problems) > 0 {
			j.fail(strings.Join(problems, "; "))
			return
		}
		j.done()
	})
}

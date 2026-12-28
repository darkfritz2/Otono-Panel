package api

// The web server of every server for accounts (docs/WEB_SERVER.md, "Several servers"): one list,
// and one choice for all of them, applied to one server at a time.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"

	"otonopanel/v3/internal/store"
)

type webServer struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	IsLocal  bool   `json:"isLocal"`
	Stack    string `json:"stack"`
	Label    string `json:"label"`
	Sites    int    `json:"sites"`
	Job      string `json:"job"` // state of its last switch: queued, running, completed, failed or ""
	Error    string `json:"error"`
	endpoint string
}

// webServers lists the servers that have sites or can have them.
func (s *Server) webServers() ([]webServer, error) {
	where := ""
	if s.Store.PanelOnly() {
		where = " AND n.is_local=0"
	}
	rows, err := s.Store.DB.Query(`SELECT n.id,n.name,n.status,n.is_local,n.endpoint,
		(SELECT COUNT(*) FROM sites s JOIN accounts a ON a.id=s.account_id WHERE s.node_id=n.id AND a.status='active' AND s.status NOT IN ('suspended','terminated')),
		COALESCE(j.status,''),COALESCE(j.error,'')
		FROM nodes n LEFT JOIN jobs j ON j.id=(SELECT MAX(id) FROM jobs k WHERE k.type='web.stack' AND COALESCE(JSON_VALUE(k.payload,'$.nodeId'),0) IN (n.id,IF(n.is_local,0,n.id)))
		WHERE n.status<>'joining' AND n.replaced_by IS NULL AND n.role<>?`+where+` ORDER BY n.is_local DESC,n.id`, store.DNSRole)
	if err != nil {
		return nil, err
	}
	list := []webServer{}
	for rows.Next() {
		var v webServer
		if err := rows.Scan(&v.ID, &v.Name, &v.Status, &v.IsLocal, &v.endpoint, &v.Sites, &v.Job, &v.Error); err != nil {
			rows.Close()
			return nil, err
		}
		list = append(list, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range list {
		list[i].Stack = s.nodeStack(list[i].ID)
		list[i].Label = stackLabels[list[i].Stack]
	}
	return list, nil
}

// accountServers are the servers an action on every server for accounts is about: all of them,
// or the one of ?node=. It writes the refusal when there is none.
func (s *Server) accountServers(w http.ResponseWriter, r *http.Request) ([]webServer, bool) {
	servers, err := s.webServers()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return nil, false
	}
	if r.URL.Query().Get("node") != "" {
		c, ok := s.chosenServer(w, r)
		if !ok {
			return nil, false
		}
		servers = slices.DeleteFunc(servers, func(v webServer) bool { return v.ID != c.id })
	}
	if len(servers) == 0 {
		writeError(w, 409, "no_server", store.ErrNoHosting.Error())
		return nil, false
	}
	return servers, true
}

// stackBusy refuses a switch while another one is queued or running.
func (s *Server) stackBusy(w http.ResponseWriter) bool {
	var running int
	err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='web.stack' AND status IN ('queued','running')").Scan(&running)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
	} else if running > 0 {
		writeError(w, 409, "busy", "A web server switch is already queued or running")
	}
	return err != nil || running > 0
}

// toSwitch picks the servers with these ids: the ones that do not run the stack yet, and the names of all.
// It writes the refusal of an unknown server or one that does not answer.
func toSwitch(w http.ResponseWriter, servers []webServer, ids []int64, stack string) (switching []int64, names []string, ok bool) {
	switching, names = []int64{}, []string{}
	for _, server := range servers {
		if !slices.Contains(ids, server.ID) {
			continue
		}
		if !server.IsLocal && server.Status != "online" {
			writeError(w, 409, "server_offline", server.Name+" does not answer: leave it out, or try again when it is back")
			return nil, nil, false
		}
		names = append(names, server.Name)
		if server.Stack != stack {
			switching = append(switching, server.ID)
		}
	}
	if len(names) != len(ids) {
		writeError(w, 400, "validation_failed", "One of the servers is not a server for accounts")
		return nil, nil, false
	}
	return switching, names, true
}

// serverWebStacks: GET /api/server/webstacks lists the web server of every server;
// POST {"stack":"openlitespeed","nodes":[2,3]} switches the named ones, one after the other: the
// next one starts only when the one before it serves its sites. A choice for all of them is
// kept for servers that join later (worker.jobNodePHP). Servers that are not named keep what they have.
func (s *Server) serverWebStacks(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	servers, err := s.webServers()
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	common, _ := s.Store.Setting(store.CommonStackKey, "").(string)
	if r.Method == http.MethodGet {
		choices := []map[string]any{}
		for _, name := range []string{"apache", "nginx_apache", "openlitespeed"} {
			choices = append(choices, map[string]any{"stack": name, "label": stackLabels[name], "unavailable": s.stackPreflight(0, name)["unavailable"]})
		}
		writeJSON(w, 200, map[string]any{"servers": servers, "common": common, "commonLabel": stackLabels[common], "choices": choices})
		return
	}
	var body struct {
		Stack string  `json:"stack"`
		Nodes []int64 `json:"nodes"`
	}
	if !decode(w, r, &body) {
		return
	}
	if !slices.Contains([]string{"apache", "nginx_apache", "openlitespeed"}, body.Stack) {
		writeError(w, 400, "validation_failed", "Stack must be apache, nginx_apache or openlitespeed")
		return
	}
	chosen, names, ok := toSwitch(w, servers, body.Nodes, body.Stack)
	if !ok {
		return
	}
	if len(names) == 0 {
		writeError(w, 400, "validation_failed", "Choose at least one server for accounts")
		return
	}
	if s.stackBusy(w) {
		return
	}
	// Servers that join later get the choice for all servers, once every one of them has it: a
	// trial on one server, or a switch that failed, says nothing about new ones.
	forAll := len(names) == len(servers)
	var job int64
	if len(chosen) > 0 {
		raw, _ := json.Marshal(map[string]any{"stack": body.Stack, "nodeId": chosen[0], "nextNodes": chosen[1:], "forAll": forAll})
		res, err := s.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) VALUES ('web.stack','queued',?)`, string(raw))
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		job, _ = res.LastInsertId()
	}
	if forAll && len(chosen) == 0 {
		if err := s.Store.SetSetting(store.CommonStackKey, body.Stack); err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "web.stack.all", "server", "web", map[string]any{"stack": body.Stack, "servers": names, "before": common})
	writeJSON(w, 202, map[string]any{"jobId": job, "switching": len(chosen), "message": fmt.Sprintf("%d of %d servers to switch", len(chosen), len(names))})
}

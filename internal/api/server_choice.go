package api

// Which server a server page shows (docs/REMOTE_NODES.md): ?node=<id>, the panel's own
// without it. Only the pages in serverPages (web/app.js) send it; a handler that does not
// read it works on the panel's own server.

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"otonopanel/v3/internal/store"
	"otonopanel/v3/internal/worker"
)

type chosenServer struct {
	id       int64
	name     string
	hostname string // "" for the panel's own server
	endpoint string
	local    bool
}

// chosenServer reads ?node=. It writes the error of a server that is not there or has not
// joined yet: falling back to the panel's own would act on the wrong machine.
func (s *Server) chosenServer(w http.ResponseWriter, r *http.Request) (chosenServer, bool) {
	var c chosenServer
	raw := r.URL.Query().Get("node")
	if raw == "" {
		id, err := s.Store.ControlNodeID()
		if err == nil {
			c.id, c.local = id, true
			err = s.Store.ControlEndpoint(&c.endpoint)
		}
		if err != nil {
			writeError(w, 500, "internal_error", err.Error())
			return c, false
		}
		return c, true
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	var status string
	var replaced bool
	if err != nil || s.Store.DB.QueryRow("SELECT id,name,hostname,endpoint,is_local,status,replaced_by IS NOT NULL FROM nodes WHERE id=?", id).Scan(&c.id, &c.name, &c.hostname, &c.endpoint, &c.local, &status, &replaced) != nil {
		writeError(w, 404, "not_found", "This server is not in the panel")
		return c, false
	}
	if status == "joining" {
		writeError(w, 409, "not_ready", "This server has not joined yet")
		return c, false
	}
	if replaced {
		// Replaced as lost: its accounts and zones are served elsewhere, and what it holds is old. It
		// gets no setting and no command until it is taken back (takeBackServer) or removed.
		writeError(w, 409, "held_back", c.name+" was replaced and is held back: take it back or remove it on the Servers page first")
		return c, false
	}
	if c.local {
		c.hostname = ""
	} else if status == "offline" { // said at once, instead of a page that waits for each call to time out
		writeError(w, 503, "server_offline", c.name+" does not answer. The panel tries it again every minute.")
		return c, false
	}
	return c, true
}

// chosenCall is serverCall on the server of ?node=.
func (s *Server) chosenCall(w http.ResponseWriter, r *http.Request, op string, payload map[string]any) (map[string]any, bool) {
	c, ok := s.serverFor(w, r, op, payload)
	if !ok {
		return nil, false
	}
	result, err := s.Agent.Call(c.endpoint, op, payload)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return nil, false
	}
	return result, true
}

// serverFor is chosenServer for one operation: without ?node=, a service that a panel's server
// installed for the panel only lacks is the one of the first other server, as in serverCall.
func (s *Server) serverFor(w http.ResponseWriter, r *http.Request, op string, payload map[string]any) (chosenServer, bool) {
	c, ok := s.chosenServer(w, r)
	if !ok || r.URL.Query().Get("node") != "" || !store.NeedsHosting(op, payload) || !s.Store.PanelOnly() {
		return c, ok
	}
	err := s.Store.SettingEndpoint(op, payload, &c.endpoint)
	if errors.Is(err, store.ErrNoHosting) {
		writeError(w, 409, "no_server", err.Error())
		return c, false
	}
	if err == nil {
		err = s.Store.DB.QueryRow("SELECT id,name,hostname,is_local FROM nodes WHERE endpoint=? AND is_local=0", c.endpoint).Scan(&c.id, &c.name, &c.hostname, &c.local)
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return c, false
	}
	return c, true
}

type askedServer struct {
	id             int64
	name, endpoint string
	result         map[string]any
	err            error
}

// joinedServers lists the servers that have joined; where is SQL text, constants only.
func (s *Server) joinedServers(where string) ([]askedServer, error) {
	// Not one that was replaced as lost: when it answers again it is held back until it is taken back.
	rows, err := s.Store.DB.Query("SELECT id,name,endpoint FROM nodes WHERE status<>'joining' AND replaced_by IS NULL AND (" + where + ") ORDER BY is_local DESC,id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []askedServer
	for rows.Next() {
		var v askedServer
		if err := rows.Scan(&v.id, &v.name, &v.endpoint); err != nil {
			return nil, err
		}
		list = append(list, v)
	}
	return list, rows.Err()
}

// askAll runs one operation on several servers at once and returns every answer.
func (s *Server) askAll(servers []askedServer, op string, payload map[string]any) []askedServer {
	var wait sync.WaitGroup
	for i := range servers {
		wait.Add(1)
		go func() {
			defer wait.Done()
			servers[i].result, servers[i].err = s.Agent.Call(servers[i].endpoint, op, payload)
		}()
	}
	wait.Wait()
	return servers
}

// askJoined runs one operation on every server for accounts, the panel's own first. A server that is
// offline is not asked, it would only wait for its time-out: its answer is that error.
func (s *Server) askJoined(op string, payload map[string]any) ([]askedServer, error) {
	servers, err := s.joinedServers("role<>'dns' AND status<>'offline'")
	if err != nil {
		return nil, err
	}
	away, err := s.joinedServers("role<>'dns' AND status='offline'")
	if err != nil {
		return nil, err
	}
	answers := s.askAll(servers, op, payload)
	for _, server := range away {
		server.err = errors.New("offline")
		answers = append(answers, server)
	}
	return answers, nil
}

// everyServer asks every server for accounts (?node=all) and returns those that answered. A server
// that does not is named in problems: the others' rows are still worth showing.
func (s *Server) everyServer(w http.ResponseWriter, op string, payload map[string]any) (answered []askedServer, problems []string, ok bool) {
	where := "role<>'dns'"
	if s.Store.PanelOnly() {
		where += " AND is_local=0"
	}
	away, err := s.joinedServers(where + " AND status='offline'") // not asked: each would wait for its time-out
	var servers []askedServer
	if err == nil {
		servers, err = s.joinedServers(where + " AND status<>'offline'")
	}
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return nil, nil, false
	}
	problems = []string{}
	for _, server := range away {
		problems = append(problems, server.name+": offline")
	}
	for _, server := range s.askAll(servers, op, payload) {
		if server.err != nil {
			problems = append(problems, server.name+": "+server.err.Error())
		} else {
			answered = append(answered, server)
		}
	}
	return answered, problems, true
}

// onNode adds the chosen server to the details of an audit entry.
func onNode(r *http.Request, details map[string]any) map[string]any {
	if node := r.URL.Query().Get("node"); node != "" {
		if details == nil {
			details = map[string]any{}
		}
		details["node"] = fmt.Sprintf("%.20s", node)
	}
	return details
}

// setting reads (save false) or saves a setting that applies to every server. Without ?node=
// it is the common value: one server takes it or the save fails, the others follow, and what
// they say is added to the answer (otherServers). With ?node= it is that server's own value,
// which a common save then leaves alone.
func (s *Server) setting(w http.ResponseWriter, r *http.Request, name, op string, payload map[string]any, save bool) (map[string]any, bool) {
	if save && worker.OnlyAction(op, payload) && !s.ownValue(r) {
		return s.actionEverywhere(w, op, payload)
	}
	c, ok := s.settingServer(w, r, name, op, payload, save)
	if !ok {
		return nil, false
	}
	// The common value is kept before a server has it: a panel that stops in between then leaves a
	// value that shows as not confirmed (Servers page), not one that only the first server knows.
	common := save && !s.ownValue(r)
	kept, undo := payload, func() {}
	if common {
		var err error
		if kept, undo, err = worker.KeepFirst(s.Store, name, op, payload); err != nil {
			writeError(w, 500, "internal_error", "Not saved: the panel could not keep the setting for its servers. "+err.Error())
			return nil, false
		}
	}
	result, err := s.Agent.Call(c.endpoint, op, payload)
	if err != nil {
		undo()
		writeError(w, 502, "agent_error", err.Error())
		return nil, false
	}
	if save && !s.keepOwn(w, r, c, name, op, payload) {
		return nil, false
	}
	if common {
		if problems := worker.SendKept(s.Store, s.Agent, name, op, kept); len(problems) > 0 && result != nil {
			result["otherServers"] = problems
		}
	}
	return result, true
}

// actionEverywhere does something once on every server, those with a value of their own
// included. The answer is the first server's; it fails only when no server did it.
func (s *Server) actionEverywhere(w http.ResponseWriter, op string, payload map[string]any) (map[string]any, bool) {
	where := "role<>'dns'"
	if store.NeedsHosting(op, payload) && s.Store.PanelOnly() {
		where += " AND is_local=0"
	}
	servers, err := s.joinedServers(where)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return nil, false
	}
	var result map[string]any
	problems := []string{}
	for _, server := range s.askAll(servers, op, payload) {
		if server.err != nil {
			problems = append(problems, server.name+": "+server.err.Error())
		} else if result == nil {
			result = server.result
		}
	}
	if len(problems) == len(servers) {
		writeError(w, 502, "agent_error", strings.Join(append(problems, "no server did it"), "; "))
		return nil, false
	}
	if result != nil && len(problems) > 0 {
		result["otherServers"] = problems
	}
	return result, true
}

// settingServer is the server a setting is read from and saved on first.
func (s *Server) settingServer(w http.ResponseWriter, r *http.Request, name, op string, payload map[string]any, save bool) (chosenServer, bool) {
	var c chosenServer
	if !s.ownValue(r) {
		id, endpoint, err := worker.SettingServer(s.Store, name, op, payload)
		if errors.Is(err, worker.ErrAllOwn) && !save {
			err = nil
		}
		switch {
		case errors.Is(err, store.ErrNoHosting):
			writeError(w, 409, "no_server", err.Error())
		case errors.Is(err, worker.ErrAllOwn):
			writeError(w, 409, "all_own", err.Error())
		case errors.Is(err, worker.ErrNoNginx), errors.Is(err, worker.ErrNoPHP):
			writeError(w, 409, "not_available", err.Error())
		case err != nil:
			writeError(w, 500, "internal_error", err.Error())
		}
		c.id, c.endpoint = id, endpoint
		return c, err == nil
	}
	c, ok := s.chosenServer(w, r)
	if !ok {
		return c, false
	}
	var role string
	_ = s.Store.DB.QueryRow("SELECT role FROM nodes WHERE id=?", c.id).Scan(&role)
	if role == store.DNSRole || c.local && store.NeedsHosting(op, payload) && s.Store.PanelOnly() {
		writeError(w, 409, "no_hosting", "This server does not have what this setting is about")
		return c, false
	}
	if op == "nginx.settings" && s.nodeStack(c.id) != "nginx_apache" {
		writeError(w, 409, "not_available", worker.ErrNoNginx.Error())
		return c, false
	}
	return c, true
}

// ownValue reports whether a request is about one server's own value. A panel with one server
// for accounts and nothing else has only common values.
func (s *Server) ownValue(r *http.Request) bool {
	if r.URL.Query().Get("node") == "" {
		return false
	}
	var servers int
	err := s.Store.DB.QueryRow("SELECT COUNT(*) FROM nodes WHERE status<>'joining' AND role<>'dns' AND replaced_by IS NULL").Scan(&servers)
	return err != nil || servers > 1
}

// keepOwn keeps what a server took as its own value, when the request named the server.
func (s *Server) keepOwn(w http.ResponseWriter, r *http.Request, c chosenServer, name, op string, payload map[string]any) bool {
	if !s.ownValue(r) || worker.OnlyAction(op, payload) {
		return true
	}
	if err := worker.SaveOwn(s.Store, c.id, name, op, payload); err != nil {
		writeError(w, 500, "internal_error", "The server took the setting, but the panel could not keep it as this server's own: save it again. "+err.Error())
		return false
	}
	return true
}

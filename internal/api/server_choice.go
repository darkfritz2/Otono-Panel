package api

// Which server a server page shows (docs/REMOTE_NODES.md): ?node=<id>, the panel's own
// without it. Only the pages in serverPages (web/app.js) send it; a handler that does not
// read it works on the panel's own server.

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"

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
	if err != nil || s.Store.DB.QueryRow("SELECT id,name,hostname,endpoint,is_local,status FROM nodes WHERE id=?", id).Scan(&c.id, &c.name, &c.hostname, &c.endpoint, &c.local, &status) != nil {
		writeError(w, 404, "not_found", "This server is not in the panel")
		return c, false
	}
	if status == "joining" {
		writeError(w, 409, "not_ready", "This server has not joined yet")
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

// everyServer is serverCall for a setting that applies to every server: the panel's own
// takes it or the save fails; what the others say is added to the answer (otherServers).
func (s *Server) everyServer(w http.ResponseWriter, name, op string, payload map[string]any) (map[string]any, bool) {
	result, ok := s.serverCall(w, op, payload)
	if ok {
		s.toOtherServers(result, name, op, payload)
	}
	return result, ok
}

func (s *Server) toOtherServers(result map[string]any, name, op string, payload map[string]any) {
	if problems := worker.ToOtherServers(s.Store, s.Agent, name, op, payload); len(problems) > 0 && result != nil {
		result["otherServers"] = problems
	}
}

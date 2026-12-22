package api

// The web stack and the PHP runtimes of each server (docs/REMOTE_NODES.md). A server that
// joined runs a stack of its own: rendering its sites for the panel's stack would make its
// agent refuse them.

import (
	"log"
	"slices"
	"strings"

	"otonopanel/v3/internal/worker"
)

// accountNode is the server an account lives on, 0 (the panel's own) when it is not known.
func (s *Server) accountNode(accountID int64) (nodeID int64) {
	_ = s.Store.DB.QueryRow("SELECT node_id FROM accounts WHERE id=?", accountID).Scan(&nodeID)
	return nodeID
}

// siteNode is the server a site lives on.
func (s *Server) siteNode(siteID int64) (nodeID int64) {
	_ = s.Store.DB.QueryRow("SELECT node_id FROM sites WHERE id=?", siteID).Scan(&nodeID)
	return nodeID
}

// nodeStack is the web stack of a server; 0 and the panel's own row mean webStack().
func (s *Server) nodeStack(nodeID int64) string {
	var local bool
	var stack, endpoint, status string
	if nodeID == 0 || s.Store.DB.QueryRow("SELECT is_local,web_stack,endpoint,status FROM nodes WHERE id=?", nodeID).Scan(&local, &stack, &endpoint, &status) != nil || local {
		return s.webStack()
	}
	if stackEngines[stack] == nil && status == "online" {
		s.readNodeStack(nodeID, endpoint)
		_ = s.Store.DB.QueryRow("SELECT web_stack FROM nodes WHERE id=?", nodeID).Scan(&stack)
	}
	if stackEngines[stack] == nil {
		return "apache" // what a server that joins is installed with
	}
	return stack
}

// readNodeStack stores what a server's agent says it runs. An agent that does not answer
// changes nothing.
func (s *Server) readNodeStack(nodeID int64, endpoint string) {
	if result, err := s.Agent.Call(endpoint, "web.stack", map[string]any{"action": "status"}); err != nil {
		log.Printf("web stack of node %d: %v", nodeID, err)
	} else if stack, _ := result["stack"].(string); stackEngines[stack] != nil {
		_, _ = s.Store.DB.Exec("UPDATE nodes SET web_stack=? WHERE id=?", stack, nodeID)
	}
	if status, err := s.Agent.Call(endpoint, "php.stack", map[string]any{"action": "status"}); err != nil {
		log.Printf("PHP versions of node %d: %v", nodeID, err)
	} else {
		worker.StoreNodePHP(s.Store, nodeID, status)
	}
}

// nodeHasPHP reports whether a server besides the panel's own has a runtime. known is false
// for the panel's own server, whose runtimes are in php_versions.
func (s *Server) nodeHasPHP(nodeID int64, version, handler string) (has, known bool) {
	var local bool
	var runtimes, endpoint, status string
	read := func() error {
		return s.Store.DB.QueryRow("SELECT is_local,php_runtimes,endpoint,status FROM nodes WHERE id=?", nodeID).Scan(&local, &runtimes, &endpoint, &status)
	}
	if nodeID == 0 || read() != nil || local {
		return false, false
	}
	if runtimes == "" { // not asked yet
		if status == "online" {
			s.readNodeStack(nodeID, endpoint)
		}
		if read() != nil || runtimes == "" {
			return false, false
		}
	}
	return slices.Contains(strings.Split(runtimes, ","), version+"/"+handler), true
}

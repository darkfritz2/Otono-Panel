package api

// Server modules behind account pages. A page whose module is not active on this server is
// left out of the account menu (GET /api/account/features: "unavailable"), shows the reason
// when opened directly, and its API refuses with the same reason: one list for all three.

import (
	"log"
	"net/http"
	"sync"
	"time"
)

// stackModulesOff lists the account features a web stack cannot serve, with the reason the
// account sees.
func stackModulesOff(stack string) map[string]string {
	off := map[string]string{}
	if stack != "nginx_apache" {
		off["nginx_cache"] = "NGINX is not active on this server: the page cache needs the NGINX + Apache web stack."
		off["web_disk"] = "Web Disk needs the NGINX + Apache web stack, which is not active on this server."
	}
	if stack != "lsws" && stack != "openlitespeed" {
		off["lscache"] = "LiteSpeed Cache needs a LiteSpeed web server, which is not active on this server."
	}
	if stack == "openlitespeed" {
		off["ip_blocker"] = "The IP blocker uses .htaccess rules, which the OpenLiteSpeed web stack ignores."
	}
	return off
}

// moduleOff answers 409 with the reason when the feature's module is not active on the
// server of the account; account 0 is an administrator's view of the panel's own server.
func (s *Server) moduleOff(w http.ResponseWriter, accountID int64, feature string) bool {
	return s.nodeModuleOff(w, s.accountNode(accountID), feature)
}

// nodeModuleOff is moduleOff for a server.
func (s *Server) nodeModuleOff(w http.ResponseWriter, nodeID int64, feature string) bool {
	if reason := stackModulesOff(s.nodeStack(nodeID))[feature]; reason != "" {
		writeError(w, http.StatusConflict, "not_available", reason)
		return true
	}
	return false
}

// wafStatus caches wafOff per server for 30 s: the agent's status runs rpm, which can wait on
// dnf's lock.
var wafStatus struct {
	sync.Mutex
	servers map[int64]wafAnswer
}

type wafAnswer struct {
	reason string
	at     time.Time
}

func forgetWAFStatus() {
	wafStatus.Lock()
	wafStatus.servers = nil
	wafStatus.Unlock()
}

// wafOff is why the WAF switch of an account on a server has no effect, or "" when the
// ModSecurity rule set is installed and on there. A failed status call counts as on (logged): the
// page then shows its own errors.
func (s *Server) wafOff(nodeID int64) string {
	if s.nodeStack(nodeID) == "openlitespeed" {
		return "This server runs OpenLiteSpeed, on which the panel has no ModSecurity, so the WAF switch has no effect."
	}
	wafStatus.Lock()
	known, ok := wafStatus.servers[nodeID]
	wafStatus.Unlock()
	if ok && time.Since(known.at) < 30*time.Second {
		return known.reason
	}
	var endpoint string
	err := s.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE id=? OR ?=0 AND is_local=1 ORDER BY id LIMIT 1", nodeID, nodeID).Scan(&endpoint)
	var status map[string]any
	if err == nil {
		status, err = s.Agent.Call(endpoint, "waf.crs", map[string]any{"action": "status"})
	}
	if err != nil {
		log.Printf("waf status of node %d: %v", nodeID, err)
		return ""
	}
	reason := ""
	if installed, _ := status["installed"].(bool); !installed {
		reason = "ModSecurity and its rule set are not installed on this account's server, so the WAF switch has no effect."
	} else if enabled, _ := status["enabled"].(bool); !enabled {
		reason = "The administrator turned the ModSecurity rule set off on this account's server, so the WAF switch has no effect."
	}
	wafStatus.Lock()
	if wafStatus.servers == nil {
		wafStatus.servers = map[int64]wafAnswer{}
	}
	wafStatus.servers[nodeID] = wafAnswer{reason, time.Now()}
	wafStatus.Unlock()
	return reason
}

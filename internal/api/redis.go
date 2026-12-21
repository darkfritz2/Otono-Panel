package api

// Redis per account (docs/REDIS.md; agent side: cmd/otono-agent/redis_account.go). An account
// whose feature list has "redis" turns on its own Redis: one process as its user, on a Unix
// socket only, with the memory limit of the tweak redis.memory_mb.

import (
	"net/http"
)

// redisTarget is the account's user name and its server's agent. Suspended accounts have none.
func (s *Server) redisTarget(accountID int64) (username, endpoint string, ok bool) {
	err := s.Store.DB.QueryRow("SELECT a.username,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.status='active'", accountID).Scan(&username, &endpoint)
	return username, endpoint, err == nil
}

// accountRedis: GET /api/account/redis is the state; POST {"action": "enable"|"disable"|"flush"}
// changes it.
func (s *Server) accountRedis(w http.ResponseWriter, r *http.Request) {
	accountID, ok := s.requireAccountFeature(w, r, "redis")
	if !ok {
		return
	}
	username, endpoint, ok := s.redisTarget(accountID)
	if !ok {
		writeError(w, 404, "not_found", "Account not found or not active")
		return
	}
	limit, action := s.Store.TweakInt("redis.memory_mb"), "status"
	if r.Method != http.MethodGet {
		var body struct {
			Action string `json:"action"`
		}
		if !decode(w, r, &body) {
			return
		}
		if body.Action != "enable" && body.Action != "disable" && body.Action != "flush" {
			writeError(w, 400, "validation_failed", "Unknown action")
			return
		}
		action = body.Action
	}
	// The limit is the administrator's, never the request's.
	res, err := s.Agent.Call(endpoint, "redis.account", map[string]any{"action": action, "username": username, "memoryMb": limit})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	if action != "status" {
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "redis."+action, "account", username, map[string]any{"memoryMb": limit})
	}
	res["limitMb"] = limit
	writeJSON(w, 200, res)
}

// serverRedis: GET /api/server/redis says whether the Redis server is installed and how many
// accounts use it; POST /api/server/redis/install installs it (valkey on EL10).
func (s *Server) serverRedis(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var endpoint string
	if err := s.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
		writeError(w, 500, "internal_error", "This server's node could not be read")
		return
	}
	action := "status"
	if r.Method == http.MethodPost {
		action = "install"
	}
	res, err := s.Agent.Call(endpoint, "redis.server", map[string]any{"action": action})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	if action == "install" {
		server, _ := res["server"].(string)
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "redis.install", "server", server, nil)
	}
	res["limitMb"] = s.Store.TweakInt("redis.memory_mb")
	writeJSON(w, 200, res)
}

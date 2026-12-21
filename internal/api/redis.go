package api

// Redis per account (docs/REDIS.md; agent side: cmd/otono-agent/redis_account.go). An account
// whose feature list has "redis" turns on its own Redis: one process as its user, on a Unix
// socket only, with the memory limit of the tweak redis.memory_mb.

import (
	"log"
	"net/http"
)

// redisSweepAsked holds at most one waiting request for a sweep: a change made while a
// sweep runs is not lost, and many changes in a row make one more run, not many.
var redisSweepAsked = make(chan struct{}, 1)

// RedisSweepAsked is read by the one loop that runs the sweeps (cmd/otonod).
func RedisSweepAsked() <-chan struct{} { return redisSweepAsked }

// redisSweepSoon asks for a sweep after a change to what an account may use.
func redisSweepSoon() {
	select {
	case redisSweepAsked <- struct{}{}:
	default:
	}
}

// RedisSweep turns off the Redis of every account whose feature list no longer has the
// feature. A feature goes in many ways (the list is edited, the account or its package gets
// another list, the package changes in a job or through WHMCS), so this one check runs after
// the changes made on the panel's pages (redisSweepSoon) and once an hour for the rest.
// A unit whose user is no account of the panel is left for the administrator's page.
// shortcut: this server's accounts only, like the administrator's page.
func (s *Server) RedisSweep() {
	var endpoint string
	if s.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&endpoint) != nil {
		return
	}
	res, err := s.Agent.Call(endpoint, "redis.server", map[string]any{"action": "status"})
	if err != nil {
		return
	}
	for _, username := range anyStrings(res["users"]) {
		var id int64
		if s.Store.DB.QueryRow("SELECT id FROM accounts WHERE username=? AND status IN ('active','suspended') AND node_id IN (SELECT id FROM nodes WHERE is_local=1)", username).Scan(&id) != nil {
			continue
		}
		// A failed read keeps the Redis: only a clear "off" removes it.
		if features, err := s.effectiveFeatures(id); err != nil || features["redis"] {
			continue
		}
		if _, err := s.Agent.Call(endpoint, "redis.server", map[string]any{"action": "disable", "username": username}); err != nil {
			log.Printf("redis of %s (feature removed): %v", username, err)
			continue
		}
		_ = s.Store.Audit(0, "system", "redis.disable", "account", username, map[string]any{"reason": "the feature list no longer has Redis"})
	}
}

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
	if action != "status" {
		// Also a failed try: the agent may have written the unit before the start failed.
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "redis."+action, "account", username, map[string]any{"memoryMb": limit, "failed": err != nil})
	}
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	res["limitMb"] = limit
	writeJSON(w, 200, res)
}

// serverRedis: GET /api/server/redis says whether the Redis server is installed and which
// accounts use it; POST /api/server/redis/install installs it (valkey on EL10); POST
// /api/server/redis/disable {"username"} turns one account's Redis off.
// shortcut: this server's accounts only, add a node choice when accounts on other nodes use Redis.
func (s *Server) serverRedis(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var endpoint string
	if err := s.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE is_local=1 ORDER BY id LIMIT 1").Scan(&endpoint); err != nil {
		writeError(w, 500, "internal_error", "This server's node could not be read")
		return
	}
	payload := map[string]any{"action": "status"}
	if r.Method == http.MethodPost {
		payload["action"] = r.PathValue("action")
		if payload["action"] != "install" && payload["action"] != "disable" {
			writeError(w, 404, "not_found", "Unknown action")
			return
		}
		var body struct {
			Username string `json:"username"`
		}
		if !decode(w, r, &body) {
			return
		}
		payload["username"] = body.Username
	}
	action := payload["action"].(string)
	res, err := s.Agent.Call(endpoint, "redis.server", payload)
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	if action != "status" {
		target, _ := res["server"].(string)
		if action == "disable" {
			target = payload["username"].(string)
		}
		_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "redis."+action, "server", target, nil)
	}
	res["limitMb"] = s.Store.TweakInt("redis.memory_mb")
	writeJSON(w, 200, res)
}

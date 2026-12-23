package api

import (
	"net/http"
	"strconv"
)

// serverLogs: GET /api/server/logs?source=&search=&lines=[&node=] (administrators): the newest lines of
// one of the server's logs. Without a source: which logs the server has. The agent holds the list.
func (s *Server) serverLogs(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	query := r.URL.Query()
	lines, _ := strconv.Atoi(query.Get("lines"))
	if lines <= 0 {
		lines = 200
	}
	if result, ok := s.chosenCall(w, r, "server.logs", map[string]any{"source": query.Get("source"), "search": query.Get("search"), "lines": lines}); ok {
		writeJSON(w, 200, result)
	}
}

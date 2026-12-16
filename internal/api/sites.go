package api

// Web engines a new site may use.

import "net/http"

// listSiteEngines lists the engines the server's web stack offers; the first is the
// default for new sites.
func (s *Server) listSiteEngines(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	labels := map[string]string{"apache": "Apache", "nginx": "NGINX", "openlitespeed": "OpenLiteSpeed", "litespeed": "LiteSpeed", "lsws": "LiteSpeed Enterprise"}
	stack := s.webStack()
	engines := []map[string]any{}
	for i, name := range stackEngines[stack] {
		engines = append(engines, map[string]any{"name": name, "label": labels[name], "available": true, "default": i == 0})
	}
	writeJSON(w, 200, map[string]any{"stack": stack, "engines": engines})
}

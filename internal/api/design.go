package api

import (
	"net/http"
	"slices"

	"otonopanel/v3/internal/store"
)

// myDesign: GET and PUT /api/me/design. The panel design the user picked for themself, kept with the
// user so it follows them to every browser. Empty: the server's design (Tweak settings, Display).
func (s *Server) myDesign(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	if user == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "Sign in required")
		return
	}
	var body struct {
		Design string `json:"design"`
	}
	if r.Method == http.MethodGet {
		_ = s.Store.DB.QueryRow("SELECT design FROM users WHERE id=?", user.ID).Scan(&body.Design)
		writeJSON(w, http.StatusOK, body)
		return
	}
	if !decode(w, r, &body) {
		return
	}
	if tweak, _ := store.TweakByKey("ui.design"); body.Design != "" && !slices.Contains(tweak.Options, body.Design) {
		writeError(w, http.StatusBadRequest, "validation_failed", "Unknown design")
		return
	}
	if !s.passwordNeeded(r) { // an administrator opened this panel: not its user
		writeError(w, http.StatusForbidden, "forbidden", "Only the user can choose a design for this account")
		return
	}
	if _, err := s.Store.DB.Exec("UPDATE users SET design=? WHERE id=?", body.Design, user.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, body)
}

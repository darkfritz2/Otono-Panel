package api

// GPG keys of an account (Email Encryption). The agent runs gpg as the account user.

import (
	"net/http"

	"otonopanel/v3/internal/security"
)

// gpgTarget loads the account the GPG request acts on. The calls are synchronous: a
// passphrase must never be stored in a job payload.
func (s *Server) gpgTarget(w http.ResponseWriter, r *http.Request) (int64, map[string]any, string, bool) {
	accountID, ok := s.scopedAccount(w, r, "email_encryption")
	if !ok {
		return 0, nil, "", false
	}
	var username, home, endpoint string
	if err := s.Store.DB.QueryRow(`SELECT a.username,a.home_dir,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.status='active'`, accountID).Scan(&username, &home, &endpoint); err != nil {
		writeError(w, 404, "not_found", "Active account not found")
		return 0, nil, "", false
	}
	return accountID, map[string]any{"username": username, "homeDir": home}, endpoint, true
}

// gpgCall runs one agent operation and writes the error for the caller.
func (s *Server) gpgCall(w http.ResponseWriter, endpoint, op string, payload map[string]any) (map[string]any, bool) {
	result, err := s.Agent.Call(endpoint, op, payload)
	if err != nil {
		writeError(w, 400, "agent_error", err.Error())
		return nil, false
	}
	return result, true
}

// gpgKeys lists the keys in the account's keyring.
func (s *Server) gpgKeys(w http.ResponseWriter, r *http.Request) {
	_, payload, endpoint, ok := s.gpgTarget(w, r)
	if !ok {
		return
	}
	if result, ok := s.gpgCall(w, endpoint, "gpg.keys", payload); ok {
		writeJSON(w, 200, result)
	}
}

// gpgImport adds an ASCII-armored key to the keyring.
func (s *Server) gpgImport(w http.ResponseWriter, r *http.Request) {
	accountID, payload, endpoint, ok := s.gpgTarget(w, r)
	if !ok {
		return
	}
	var body struct {
		Armored string `json:"armored"`
	}
	if !decode(w, r, &body) {
		return
	}
	payload["armored"] = body.Armored
	result, ok := s.gpgCall(w, endpoint, "gpg.import", payload)
	if !ok {
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "gpg.import", "account", security.Itoa(accountID), nil)
	writeJSON(w, 200, result)
}

// gpgGenerate creates a new key pair. The passphrase goes straight to the agent.
func (s *Server) gpgGenerate(w http.ResponseWriter, r *http.Request) {
	accountID, payload, endpoint, ok := s.gpgTarget(w, r)
	if !ok {
		return
	}
	var body struct{ Name, Email, Passphrase, Expire string }
	if !decode(w, r, &body) {
		return
	}
	payload["name"], payload["email"], payload["passphrase"], payload["expire"] = body.Name, body.Email, body.Passphrase, body.Expire
	result, ok := s.gpgCall(w, endpoint, "gpg.generate", payload)
	if !ok {
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "gpg.generate", "account", security.Itoa(accountID), map[string]any{"email": body.Email})
	writeJSON(w, 200, result)
}

// gpgExport returns one public key.
func (s *Server) gpgExport(w http.ResponseWriter, r *http.Request) {
	_, payload, endpoint, ok := s.gpgTarget(w, r)
	if !ok {
		return
	}
	payload["fingerprint"] = r.PathValue("fingerprint")
	if result, ok := s.gpgCall(w, endpoint, "gpg.export", payload); ok {
		writeJSON(w, 200, result)
	}
}

// gpgDelete removes one key.
func (s *Server) gpgDelete(w http.ResponseWriter, r *http.Request) {
	accountID, payload, endpoint, ok := s.gpgTarget(w, r)
	if !ok {
		return
	}
	payload["fingerprint"] = r.PathValue("fingerprint")
	result, ok := s.gpgCall(w, endpoint, "gpg.delete", payload)
	if !ok {
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "gpg.delete", "account", security.Itoa(accountID), map[string]any{"fingerprint": payload["fingerprint"]})
	writeJSON(w, 200, result)
}

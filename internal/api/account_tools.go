package api

// Small tools: local mail sending, the one-command account terminal and mail to all users.

import (
	"mime"
	"net/http"
	"os/exec"
	"strings"

	"otonopanel/v3/internal/security"
)

// sendMailMessage hands a plain-text message to the local sendmail. It does not wait for
// delivery, so a later failure is not reported.
func sendMailMessage(to, subject, body string) error {
	if to == "" {
		return nil
	}
	// A line break would start a new header. Encode folds a long subject with CRLF; this message uses LF.
	oneLine := strings.NewReplacer("\r", " ", "\n", " ")
	subject = strings.ReplaceAll(mime.QEncoding.Encode("utf-8", oneLine.Replace(subject)), "\r\n", "\n")
	message := "To: " + oneLine.Replace(to) + "\nSubject: " + subject + "\nMIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\n\n" + body + "\n"
	cmd := exec.Command("sendmail", "-t", "-oi")
	cmd.Stdin = strings.NewReader(message)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// accountTerminal: POST /api/account/terminal. Runs one command as the account's Unix user.
// Every command is audited.
func (s *Server) accountTerminal(w http.ResponseWriter, r *http.Request) {
	// A shell gives the whole account: the owner, or an extra user with the terminal area (access.go).
	if u := currentUser(r); u == nil || u.Role != "account" || sessionFrom(r) == nil {
		writeError(w, 403, "forbidden", "The terminal is for the account owner's panel session")
		return
	}
	accountID, ok := s.requireAccountFeature(w, r, "browser_terminal")
	if !ok {
		return
	}
	var body struct{ Command string }
	if !decode(w, r, &body) {
		return
	}
	if body.Command == "" || len(body.Command) > 2000 {
		writeError(w, 400, "validation_failed", "Command must be 1..2000 characters")
		return
	}
	var username, home, endpoint string
	if err := s.Store.DB.QueryRow(`SELECT a.username,a.home_dir,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?`, accountID).Scan(&username, &home, &endpoint); err != nil {
		writeError(w, 404, "not_found", "Account not found")
		return
	}
	u := currentUser(r)
	_ = s.Store.Audit(u.ID, u.Username, "account.terminal", "account", security.Itoa(accountID), map[string]any{"command": body.Command, "ip": clientIP(r)})
	result, err := s.Agent.Call(endpoint, "terminal.exec", map[string]any{"username": username, "homeDir": home, "command": body.Command, "timeoutSeconds": 30})
	if err != nil {
		writeError(w, 502, "agent_error", err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// emailAllUsers: POST /api/server/email-all. One message to every active mailbox and
// every active account's contact address.
func (s *Server) emailAllUsers(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body struct{ Subject, Body string }
	if !decode(w, r, &body) {
		return
	}
	body.Subject = strings.TrimSpace(body.Subject)
	if body.Subject == "" || strings.TrimSpace(body.Body) == "" {
		writeError(w, 400, "validation_failed", "Subject and body are required")
		return
	}
	recipients := map[string]bool{}
	// Not the archive mailboxes (mail_archive.go): they take no mail from outside.
	rows, err := s.Store.DB.Query("SELECT email FROM mailboxes b WHERE status='active' AND NOT EXISTS (SELECT 1 FROM mail_domain_archives x WHERE x.mailbox_id=b.id)")
	if err == nil {
		for rows.Next() {
			var email string
			if rows.Scan(&email) == nil && email != "" {
				recipients[email] = true
			}
		}
		rows.Close()
	}
	rows, err = s.Store.DB.Query("SELECT u.email FROM accounts a JOIN users u ON u.id=a.user_id WHERE a.status='active' AND u.email<>''")
	if err == nil {
		for rows.Next() {
			var email string
			if rows.Scan(&email) == nil && email != "" {
				recipients[email] = true
			}
		}
		rows.Close()
	}
	if len(recipients) == 0 {
		writeError(w, 400, "no_recipients", "No active recipients")
		return
	}
	sent := 0
	for email := range recipients {
		if err := sendMailMessage(email, body.Subject, body.Body); err == nil {
			sent++
		}
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "server.email_all", "server", "all", map[string]any{"sent": sent, "recipients": len(recipients), "subject": body.Subject})
	writeJSON(w, 200, map[string]any{"sent": sent, "recipients": len(recipients)})
}

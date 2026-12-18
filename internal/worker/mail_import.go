package worker

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"time"
)

// mailImport copies another server's mailbox into one here (agent mail_import.go). It may run for
// hours, so it holds a long-job slot.
func (w *Worker) mailImport(mailboxID int64, payloadRaw []byte, finish func(status, message string)) {
	var email, endpoint string
	if err := w.Store.DB.QueryRow(`SELECT b.email,n.endpoint FROM mailboxes b JOIN mail_domains m ON m.id=b.domain_id JOIN accounts a ON a.id=m.account_id JOIN nodes n ON n.id=a.node_id WHERE b.id=? AND a.status='active'`, mailboxID).Scan(&email, &endpoint); err != nil {
		finish("failed", "the mailbox is gone or its account is not active")
		return
	}
	var p struct{ Host, Login, Password string }
	_ = json.Unmarshal(payloadRaw, &p)
	result, err := w.Agent.Call(endpoint, "mail.import", map[string]any{"email": email, "host": p.Host, "username": p.Login, "password": p.Password})
	if err != nil {
		finish("failed", err.Error())
		return
	}
	message := fmt.Sprintf("%v new messages", result["imported"])
	if warning, _ := result["warning"].(string); warning != "" {
		message += "; " + warning
	}
	_ = w.Store.Audit(0, "system", "mail.import.done", "mailbox", strconv.FormatInt(mailboxID, 10), map[string]any{"email": email, "host": p.Host, "imported": result["imported"]})
	finish("completed", message)
}

// pruneSiteLogs deletes, once a day, the rotated web logs of accounts that keep them for fewer
// days than the server does (accounts.log_keep_days).
func (w *Worker) pruneSiteLogs() {
	today := time.Now().UTC().Format("2006-01-02")
	if done, _ := w.Store.Setting("logs.prunedOn", "").(string); done == today {
		return
	}
	_ = w.Store.SetSetting("logs.prunedOn", today)
	rows, err := w.Store.DB.Query(`SELECT a.log_keep_days,n.endpoint,s.domain FROM accounts a JOIN nodes n ON n.id=a.node_id JOIN sites s ON s.account_id=a.id WHERE a.log_keep_days>0`)
	if err != nil {
		log.Printf("site logs: %v", err)
		return
	}
	type target struct {
		days     int
		endpoint string
	}
	domains := map[target][]any{}
	for rows.Next() {
		var t target
		var domain string
		if rows.Scan(&t.days, &t.endpoint, &domain) == nil {
			domains[t] = append(domains[t], domain)
		}
	}
	rows.Close()
	go func() { // not on the job loop: a remote node may be slow to answer
		for t, list := range domains {
			if _, err := w.Agent.Call(t.endpoint, "logs.prune", map[string]any{"days": t.days, "domains": list}); err != nil {
				log.Printf("site logs: %v", err)
			}
		}
	}()
}

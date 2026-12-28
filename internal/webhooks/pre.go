package webhooks

// Blocking hooks: before an account is created, suspended, unsuspended or terminated, the
// panel asks every enabled webhook subscribed to "pre.<action>" and waits for its answer,
// A hook answers 2xx with {"allow": false, "reason": "..."}
// to stop the action; any other 2xx answer allows it. A hook that does not answer, or
// answers non-2xx, allows the action unless the webhook is set to fail closed.

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// PreEvents are the actions a blocking hook can stop.
var PreEvents = []string{"pre.account.create", "pre.account.suspend", "pre.account.unsuspend", "pre.account.terminate"}

// preTimeout bounds each hook; the request that triggers it waits meanwhile.
const preTimeout = 5 * time.Second

var preClient = &http.Client{
	Timeout:       preTimeout,
	Transport:     transport,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// Pre runs the blocking hooks for event. data must hold only non-secret fields (domain,
// username, package, actor): it is sent to the hook as is. It returns "" when every hook
// allows the action, else the reason to show the caller.
func Pre(db *sql.DB, event, actor string, data map[string]any) string {
	// A "*" subscription is for notifications: only an explicit pre.* event blocks.
	rows, err := db.Query(`SELECT id,url,secret,fail_closed FROM webhooks WHERE enabled=1 AND JSON_CONTAINS(events, JSON_QUOTE(?))`, event)
	if err != nil {
		// Not allowed unseen: one of the hooks may be there to refuse this.
		return "the approval hooks could not be read; try again"
	}
	type hook struct {
		id          int64
		url, secret string
		failClosed  bool
	}
	var hooks []hook
	for rows.Next() {
		var h hook
		if rows.Scan(&h.id, &h.url, &h.secret, &h.failClosed) == nil {
			hooks = append(hooks, h)
		}
	}
	rows.Close()
	if len(hooks) == 0 {
		return ""
	}
	body, _ := json.Marshal(map[string]any{"event": event, "occurredAt": time.Now().UTC().Format(time.RFC3339Nano), "actor": actor, "data": data})
	for _, h := range hooks {
		allow, reason, code, callErr := callPre(h.url, h.secret, event, body)
		status, lastErr := "delivered", ""
		if callErr != nil {
			status, lastErr = "failed", callErr.Error()
			allow = !h.failClosed
			if !allow {
				reason = "a required hook did not answer"
			}
		}
		// Recorded for the deliveries list; never sent again by Dispatch (not pending).
		_, _ = db.Exec(`INSERT INTO webhook_deliveries(webhook_id,event,payload,status,attempts,response_code,last_error,next_attempt_at,created_at) VALUES (?,?,?,?,1,?,?,UTC_TIMESTAMP(3),UTC_TIMESTAMP(3))`,
			h.id, event, string(body), status, code, cut(lastErr, 500))
		if !allow {
			if reason == "" {
				reason = "refused by a hook"
			}
			return cut(reason, 300)
		}
	}
	return ""
}

// callPre posts one blocking event and reads its verdict.
func callPre(url, secret, event string, body []byte) (bool, string, int, error) {
	secret, err := openSecret(secret)
	if err != nil {
		return false, "", 0, err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return false, "", 0, err
	}
	timestamp := fmt.Sprint(time.Now().Unix())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Otono Panel-Webhook/1")
	req.Header.Set("X-Otono-Event", event)
	req.Header.Set("X-Otono-Timestamp", timestamp)
	req.Header.Set("X-Otono-Signature", Sign(secret, timestamp, body))
	resp, err := preClient.Do(req)
	if err != nil {
		return false, "", 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return false, "", resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var verdict struct {
		Allow  *bool  `json:"allow"`
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(raw, &verdict)
	if verdict.Allow != nil && !*verdict.Allow {
		return false, verdict.Reason, resp.StatusCode, nil
	}
	return true, "", resp.StatusCode, nil
}

// cut shortens s to at most n bytes.
func cut(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

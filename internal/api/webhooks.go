package api

// Outgoing webhooks (admin): endpoints that receive signed panel events, their signing
// secrets, a test delivery and the delivery log.

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
	"otonopanel/v3/internal/webhooks"
)

type webhookBody struct {
	URL         string   `json:"url"`
	Events      []string `json:"events"`
	Enabled     *bool    `json:"enabled"`
	Description string   `json:"description"`
	FailClosed  *bool    `json:"failClosed"` // blocking hooks: refuse the action when the hook does not answer
}

// validWebhook checks the URL (http or https, no credentials) and the event names.
func validWebhook(w http.ResponseWriter, body *webhookBody) bool {
	parsed, err := url.Parse(strings.TrimSpace(body.URL))
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil || len(body.URL) > 500 {
		writeError(w, 400, "invalid_url", "URL must be http(s)://host/path without credentials")
		return false
	}
	// The connection itself is checked again (webhooks.guardDial): this is only the clear answer.
	if webhooks.LocalTarget(parsed.Hostname()) {
		writeError(w, 400, "local_url", "This address is local or private. Allow it under Tweak settings (Webhooks to local addresses) first.")
		return false
	}
	body.URL = parsed.String()
	if len(body.Events) == 0 {
		writeError(w, 400, "invalid_events", "Choose at least one event")
		return false
	}
	for _, event := range body.Events {
		if event == "*" {
			continue
		}
		known := false
		for _, allowed := range append(append([]string{}, store.WebhookEvents...), webhooks.PreEvents...) {
			if event == allowed {
				known = true
			}
		}
		if !known {
			writeError(w, 400, "invalid_events", "Unknown event: "+event)
			return false
		}
	}
	if len(body.Description) > 255 {
		body.Description = body.Description[:255]
	}
	return true
}

// listWebhooks returns the webhooks (never their secrets) and the event names.
func (s *Server) listWebhooks(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	rows, err := s.Store.DB.Query(`SELECT w.id,w.url,w.events,w.enabled,w.fail_closed,w.description,w.created_at,
		(SELECT COUNT(*) FROM webhook_deliveries d WHERE d.webhook_id=w.id AND d.status='failed'),
		(SELECT COUNT(*) FROM webhook_deliveries d WHERE d.webhook_id=w.id AND d.status='pending')
		FROM webhooks w ORDER BY w.id`)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id int64
		var link, events, description string
		var enabled, failClosed bool
		var created time.Time
		var failed, pending int
		if rows.Scan(&id, &link, &events, &enabled, &failClosed, &description, &created, &failed, &pending) != nil {
			continue
		}
		list := []string{}
		_ = json.Unmarshal([]byte(events), &list)
		items = append(items, map[string]any{"id": id, "url": link, "events": list, "enabled": enabled, "failClosed": failClosed, "description": description, "createdAt": created, "failed": failed, "pending": pending})
	}
	writeJSON(w, 200, map[string]any{"items": items, "events": store.WebhookEvents, "preEvents": webhooks.PreEvents})
}

// preHook runs the blocking hooks for event (webhooks.Pre) and returns the refusal
// reason, or "" to go ahead. data holds only fields safe to send to a hook.
func (s *Server) preHook(r *http.Request, event string, data map[string]any) string {
	actor := "system"
	if u := currentUser(r); u != nil {
		actor = u.Username
	}
	return webhooks.Pre(s.Store.DB, event, actor, data)
}

// createWebhook stores a webhook and returns its signing secret once.
func (s *Server) createWebhook(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	var body webhookBody
	if !decode(w, r, &body) || !validWebhook(w, &body) {
		return
	}
	secret := security.RandomToken(32)
	events, _ := json.Marshal(body.Events)
	enabled := body.Enabled == nil || *body.Enabled
	failClosed := body.FailClosed != nil && *body.FailClosed
	res, err := s.Store.DB.Exec("INSERT INTO webhooks(url,secret,events,enabled,fail_closed,description) VALUES (?,?,?,?,?,?)", body.URL, security.SealNodeKey(secret), string(events), enabled, failClosed, body.Description)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	id, _ := res.LastInsertId()
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "webhook.create", "webhook", security.Itoa(id), map[string]any{"url": body.URL, "events": body.Events})
	writeJSON(w, 201, map[string]any{"id": id, "secret": secret})
}

// updateWebhook changes a webhook; fields left out keep their stored values.
func (s *Server) updateWebhook(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid webhook")
		return
	}
	// Fields left out keep their stored values, so {"enabled":false} alone pauses a webhook.
	var current webhookBody
	var events string
	var enabledNow, failClosedNow bool
	if err := s.Store.DB.QueryRow("SELECT url,events,enabled,fail_closed,description FROM webhooks WHERE id=?", id).Scan(&current.URL, &events, &enabledNow, &failClosedNow, &current.Description); err != nil {
		writeError(w, 404, "not_found", "Webhook not found")
		return
	}
	_ = json.Unmarshal([]byte(events), &current.Events)
	body := webhookBody{Description: current.Description}
	if !decode(w, r, &body) {
		return
	}
	if body.URL == "" {
		body.URL = current.URL
	}
	if body.Events == nil {
		body.Events = current.Events
	}
	if body.Enabled == nil {
		body.Enabled = &enabledNow
	}
	if body.FailClosed == nil {
		body.FailClosed = &failClosedNow
	}
	if !validWebhook(w, &body) {
		return
	}
	eventsRaw, _ := json.Marshal(body.Events)
	enabled := *body.Enabled
	if _, err := s.Store.DB.Exec("UPDATE webhooks SET url=?,events=?,enabled=?,fail_closed=?,description=? WHERE id=?", body.URL, string(eventsRaw), enabled, *body.FailClosed, body.Description, id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "webhook.update", "webhook", security.Itoa(id), map[string]any{"url": body.URL, "events": body.Events, "enabled": enabled})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// deleteWebhook removes a webhook.
func (s *Server) deleteWebhook(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid webhook")
		return
	}
	if _, err := s.Store.DB.Exec("DELETE FROM webhooks WHERE id=?", id); err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "webhook.delete", "webhook", security.Itoa(id), nil)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// rotateWebhookSecret issues a new signing secret, returned once.
func (s *Server) rotateWebhookSecret(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid webhook")
		return
	}
	secret := security.RandomToken(32)
	res, err := s.Store.DB.Exec("UPDATE webhooks SET secret=? WHERE id=?", security.SealNodeKey(secret), id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeError(w, 404, "not_found", "Webhook not found")
		return
	}
	_ = s.Store.Audit(currentUser(r).ID, currentUser(r).Username, "webhook.secret.rotate", "webhook", security.Itoa(id), nil)
	writeJSON(w, 200, map[string]any{"id": id, "secret": secret})
}

// testWebhook sends a webhook.test event now and reports the result.
func (s *Server) testWebhook(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid webhook")
		return
	}
	var link, secret string
	if err := s.Store.DB.QueryRow("SELECT url,secret FROM webhooks WHERE id=?", id).Scan(&link, &secret); err != nil {
		writeError(w, 404, "not_found", "Webhook not found")
		return
	}
	body, _ := json.Marshal(map[string]any{"event": "webhook.test", "occurredAt": time.Now().UTC().Format(time.RFC3339Nano), "actor": currentUser(r).Username, "target": map[string]string{"type": "webhook", "id": security.Itoa(id)}})
	res, err := s.Store.DB.Exec("INSERT INTO webhook_deliveries(webhook_id,event,payload,status,attempts,next_attempt_at,created_at) VALUES (?,?,?,'sending',1,UTC_TIMESTAMP(3),UTC_TIMESTAMP(3))", id, "webhook.test", string(body))
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	deliveryID, _ := res.LastInsertId()
	code, sendErr := webhooks.Send(link, secret, "webhook.test", deliveryID, body)
	status, message := "delivered", ""
	if sendErr != nil {
		status, message = "failed", sendErr.Error()
	}
	_, _ = s.Store.DB.Exec("UPDATE webhook_deliveries SET status=?,response_code=?,last_error=?,delivered_at=IF(?='delivered',UTC_TIMESTAMP(3),NULL) WHERE id=?", status, code, message, status, deliveryID)
	writeJSON(w, 200, map[string]any{"delivered": sendErr == nil, "responseCode": code, "error": message})
}

// webhookDeliveries returns the last 100 deliveries of a webhook.
func (s *Server) webhookDeliveries(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	id, ok := parseID(r)
	if !ok {
		writeError(w, 400, "invalid_id", "Invalid webhook")
		return
	}
	rows, err := s.Store.DB.Query(`SELECT id,event,status,attempts,response_code,last_error,created_at FROM webhook_deliveries WHERE webhook_id=? ORDER BY id DESC LIMIT 100`, id)
	if err != nil {
		writeError(w, 500, "internal_error", err.Error())
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var deliveryID int64
		var event, status, lastError string
		var attempts, code int
		var created time.Time
		if rows.Scan(&deliveryID, &event, &status, &attempts, &code, &lastError, &created) == nil {
			items = append(items, map[string]any{"id": deliveryID, "event": event, "status": status, "attempts": attempts, "responseCode": code, "error": lastError, "createdAt": created})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

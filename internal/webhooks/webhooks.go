// Package webhooks sends queued webhook deliveries: an HTTP POST of the event JSON,
// signed with HMAC-SHA256 over "<timestamp>.<body>" with the webhook's secret.
package webhooks

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/security"
)

const (
	maxAttempts = 6
	batchSize   = 20
)

var client = &http.Client{
	Timeout:   10 * time.Second,
	Transport: Transport, // refuses local and private addresses (guard.go)
	// A redirect could send the signed event somewhere the admin did not register.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// Sign returns the signature header value for a body sent at timestamp.
func Sign(secret, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + "."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// openSecret opens a signing secret as it is stored: sealed, because whoever reads it can sign
// events the receiver takes for the panel's. One stored before sealing comes back as it is.
func openSecret(stored string) (string, error) {
	secret, err := security.OpenNodeKey(stored)
	if err != nil {
		return "", errors.New("the webhook's signing secret cannot be opened")
	}
	return secret, nil
}

// Send posts one event. It returns the HTTP status (0 when no response arrived).
func Send(url, secret, event string, deliveryID int64, body []byte) (int, error) {
	secret, err := openSecret(secret)
	if err != nil {
		return 0, err
	}
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Otono Panel-Webhook/1")
	req.Header.Set("X-Otono-Event", event)
	req.Header.Set("X-Otono-Delivery", strconv.FormatInt(deliveryID, 10))
	req.Header.Set("X-Otono-Timestamp", timestamp)
	req.Header.Set("X-Otono-Signature", Sign(secret, timestamp, body))
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

// Dispatch sends due deliveries once. Failures retry after 1, 2, 4, 8 and 16 minutes,
// then the delivery is marked failed.
func Dispatch(db *sql.DB) error {
	rows, err := db.Query(`SELECT d.id,d.event,d.payload,d.attempts,w.url,w.secret FROM webhook_deliveries d JOIN webhooks w ON w.id=d.webhook_id
		WHERE d.status='pending' AND d.next_attempt_at<=UTC_TIMESTAMP(3) AND w.enabled=1 ORDER BY d.id LIMIT ?`, batchSize)
	if err != nil {
		return err
	}
	type due struct {
		id                          int64
		event, payload, url, secret string
		attempts                    int
	}
	items := []due{}
	for rows.Next() {
		var item due
		if rows.Scan(&item.id, &item.event, &item.payload, &item.attempts, &item.url, &item.secret) == nil {
			items = append(items, item)
		}
	}
	rows.Close()
	// One goroutine per URL: a slow or dead endpoint delays only its own deliveries.
	byURL := map[string][]due{}
	for _, item := range items {
		byURL[item.url] = append(byURL[item.url], item)
	}
	var wg sync.WaitGroup
	for _, list := range byURL {
		wg.Add(1)
		go func(list []due) {
			defer wg.Done()
			for _, item := range list {
				if !deliver(db, item.id, item.event, item.payload, item.url, item.secret, item.attempts) {
					// The rest would wait for the same timeout one after another. They are put off a
					// minute without counting an attempt, so they do not fill the next batch either.
					_, _ = db.Exec(`UPDATE webhook_deliveries d JOIN webhooks w ON w.id=d.webhook_id SET d.next_attempt_at=UTC_TIMESTAMP(3)+INTERVAL 1 MINUTE
						WHERE w.url=? AND d.status='pending' AND d.next_attempt_at<=UTC_TIMESTAMP(3)`, item.url)
					return
				}
			}
		}(list)
	}
	// The next batch starts only after every goroutine of this one is done.
	wg.Wait()
	if time.Since(lastCleanup) > time.Hour {
		lastCleanup = time.Now()
		// Keep 30 days of history; deliveries still pending after 7 days (a webhook left disabled) expire.
		_, _ = db.Exec(`DELETE FROM webhook_deliveries WHERE created_at < UTC_TIMESTAMP(3) - INTERVAL 30 DAY`)
		_, _ = db.Exec(`UPDATE webhook_deliveries SET status='expired' WHERE status='pending' AND created_at < UTC_TIMESTAMP(3) - INTERVAL 7 DAY`)
	}
	return nil
}

// lastCleanup is when Dispatch last removed old deliveries.
var lastCleanup time.Time

// deliver sends one delivery and records the outcome: delivered, failed for good
// after maxAttempts, or due again after a doubled delay. It reports whether it arrived.
func deliver(db *sql.DB, id int64, event, payload, url, secret string, previous int) bool {
	code, err := Send(url, secret, event, id, []byte(payload))
	attempts := previous + 1
	switch {
	case err == nil:
		_, _ = db.Exec(`UPDATE webhook_deliveries SET status='delivered',attempts=?,response_code=?,last_error='',delivered_at=UTC_TIMESTAMP(3) WHERE id=?`, attempts, code, id)
	case attempts >= maxAttempts:
		_, _ = db.Exec(`UPDATE webhook_deliveries SET status='failed',attempts=?,response_code=?,last_error=? WHERE id=?`, attempts, code, truncate(err.Error()), id)
	default:
		_, _ = db.Exec(`UPDATE webhook_deliveries SET attempts=?,response_code=?,last_error=?,next_attempt_at=UTC_TIMESTAMP(3)+INTERVAL ? MINUTE WHERE id=?`, attempts, code, truncate(err.Error()), 1<<(attempts-1), id)
	}
	return err == nil
}

// truncate cuts an error text to 500 bytes.
func truncate(text string) string {
	if len(text) > 500 {
		// Not half a character: MariaDB would refuse the row, and the delivery would be sent again for good.
		return strings.ToValidUTF8(text[:500], "")
	}
	return text
}

// Start dispatches every 10 seconds on one goroutine, so two batches never run at once.
func Start(ctx context.Context, db *sql.DB) {
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = Dispatch(db)
			}
		}
	}()
}

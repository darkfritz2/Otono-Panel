package api

// Idempotency keys: a client that may retry a write (a timeout, a lost answer) sends
// Idempotency-Key: <its own id>. The first request runs and its answer is kept for 24 hours;
// a repeat with the same key and the same request gets that answer again instead of running
// (and queueing a job) twice. Keys are per user.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
)

var idempotencyKeyRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,100}$`)

// idempotencyMaxBody: a larger answer is not kept (the key then protects nothing).
const idempotencyMaxBody = 1 << 20

type idemRecorder struct {
	http.ResponseWriter
	code int
	body bytes.Buffer
	over bool
}

// Unwrap lets http.ResponseController reach the real writer (write deadlines of uploads).
func (r *idemRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *idemRecorder) WriteHeader(code int) {
	if r.code == 0 {
		r.code = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *idemRecorder) Write(p []byte) (int, error) {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	if !r.over {
		if r.body.Len()+len(p) > idempotencyMaxBody {
			r.over = true
			r.body.Reset()
		} else {
			r.body.Write(p)
		}
	}
	return r.ResponseWriter.Write(p)
}

// idempotent runs next once per (user, key); a repeat replays the kept answer.
func (s *Server) idempotent(w http.ResponseWriter, r *http.Request, key string, userID int64, next http.Handler) {
	if !idempotencyKeyRE.MatchString(key) {
		writeError(w, 400, "invalid_idempotency_key", "Idempotency-Key: 1 to 100 characters of A-Z, a-z, 0-9, . _ : -")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
	if err != nil {
		writeError(w, 413, "body_too_large", "Request body too large")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	// The kind of sign-in is part of the request: a kept answer is given out before the handler's
	// own checks run, so a token must not get the answer of a request that needed a panel session.
	cred := "session"
	if sessionFrom(r) == nil {
		cred = r.Header.Get("Authorization")
	}
	sum := sha256.Sum256(append([]byte(cred+"\n"+r.Method+" "+r.URL.RequestURI()+"\n"), body...))
	hash := hex.EncodeToString(sum[:])
	_, _ = s.Store.DB.Exec("DELETE FROM idempotency_keys WHERE created_at < UTC_TIMESTAMP(3) - INTERVAL 1 DAY LIMIT 100")
	if _, err := s.Store.DB.Exec("INSERT INTO idempotency_keys(user_id,idem_key,request_hash,status) VALUES (?,?,?,'pending')", userID, key, hash); err != nil {
		if !isUnique(err) {
			writeError(w, 500, "internal_error", err.Error())
			return
		}
		var oldHash, status string
		var code int
		var saved []byte
		if err := s.Store.DB.QueryRow("SELECT request_hash,status,response_code,response_body FROM idempotency_keys WHERE user_id=? AND idem_key=?", userID, key).Scan(&oldHash, &status, &code, &saved); err != nil {
			writeError(w, 409, "idempotency_in_progress", "A request with this Idempotency-Key is being handled; retry shortly")
			return
		}
		switch {
		case oldHash != hash:
			writeError(w, 422, "idempotency_mismatch", "This Idempotency-Key was used for another request")
		case status != "done":
			writeError(w, 409, "idempotency_in_progress", "A request with this Idempotency-Key is being handled; retry shortly")
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Idempotent-Replayed", "true")
			w.WriteHeader(code)
			_, _ = w.Write(saved)
		}
		return
	}
	rec := &idemRecorder{ResponseWriter: w}
	defer func() {
		// Only a success is kept: an error (a 409 or 429 whose cause goes away, a 5xx) or an
		// answer that cannot be kept frees the key, so the client may retry.
		saved, ok := idempotencyScrub(rec.body.Bytes())
		if rec.code < 200 || rec.code > 299 || rec.over || !ok {
			_, _ = s.Store.DB.Exec("DELETE FROM idempotency_keys WHERE user_id=? AND idem_key=?", userID, key)
			return
		}
		_, _ = s.Store.DB.Exec("UPDATE idempotency_keys SET status='done',response_code=?,response_body=? WHERE user_id=? AND idem_key=?", rec.code, saved, userID, key)
	}()
	rec.Header().Set("Idempotency-Key", key)
	next.ServeHTTP(rec, r)
}

// idempotencySecretRE names the answer fields that hold a secret shown once (a new FTP or
// database password, an API token, 2FA recovery codes, webhook and TSIG secrets, the panel backup's
// recovery key, the command with a token that joins a server).
var idempotencySecretRE = regexp.MustCompile(`(?i)(password|passwd|secret|token|recovery|codes|privatekey|apikey|serverkey|clientkey|^key$|^command$)`)

// idempotencyScrub is the answer as it is kept: secrets are replaced (a replay says the
// secret was shown once) so none sits in the database. An answer that is not JSON is not
// kept (ok false).
func idempotencyScrub(body []byte) ([]byte, bool) {
	if len(bytes.TrimSpace(body)) == 0 {
		return body, true
	}
	var v any
	if json.Unmarshal(body, &v) != nil {
		return nil, false
	}
	var walk func(any) any
	walk = func(x any) any {
		switch t := x.(type) {
		case map[string]any:
			for k, val := range t {
				text, _ := val.(string)
				// A link with a query can carry a one-time sign-in; otpauth:// carries the 2FA secret.
				if idempotencySecretRE.MatchString(k) || strings.Contains(text, "otpauth://") || (strings.Contains(text, "://") && strings.Contains(text, "?")) {
					t[k] = "(shown once)"
				} else {
					t[k] = walk(val)
				}
			}
		case []any:
			for i := range t {
				t[i] = walk(t[i])
			}
		}
		return x
	}
	out, err := json.Marshal(walk(v))
	return out, err == nil
}

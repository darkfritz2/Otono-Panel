package api

import (
	"encoding/binary"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/websocket"
	"otonopanel/v3/internal/security"
)

// Interactive terminals: browser (xterm.js) <-> WebSocket <-> agent pty.root / pty.user.
// Browser to server: text messages "d<input>" or "r<cols>,<rows>". Server to browser: binary output.
const (
	termIdle    = 15 * time.Minute // no keystroke for this long ends the session
	termMaxLife = 8 * time.Hour
	termRecheck = 30 * time.Second // sign-in (and account shell access) are checked again this often
)

// termOpen holds what one terminal session needs.
type termOpen struct {
	endpoint, op string
	payload      map[string]any
	auditTarget  string // audit object type and id
	auditID      string
	live         func() bool // false ends the session: signed out, suspended, shell turned off
}

// sameOrigin: a page on another site must not open a shell with the user's cookie.
func sameOrigin(r *http.Request) bool {
	o, err := url.Parse(r.Header.Get("Origin"))
	return err == nil && o.Host != "" && o.Host == r.Host
}

// termSize reads the terminal size from the query. Missing values are 0.
func termSize(r *http.Request) (int, int) {
	cols, _ := strconv.Atoi(r.URL.Query().Get("cols"))
	rows, _ := strconv.Atoi(r.URL.Query().Get("rows"))
	return cols, rows
}

// serverTerminalWS: GET /api/server/terminal/ws. A root shell on the chosen server. Cookie
// sessions only. A WebSocket upgrade is a GET with no CSRF token, so the Origin is checked.
func (s *Server) serverTerminalWS(w http.ResponseWriter, r *http.Request) {
	if !requireAdmin(w, r) {
		return
	}
	sess := sessionFrom(r)
	if sess == nil {
		writeError(w, http.StatusForbidden, "forbidden", "The terminal needs a panel session")
		return
	}
	if !sameOrigin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "Cross-origin terminal request refused")
		return
	}
	nodeID, _ := strconv.ParseInt(r.URL.Query().Get("nodeId"), 10, 64)
	var endpoint string
	if err := s.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE id=? OR (?=0 AND is_local=1) ORDER BY is_local DESC, id LIMIT 1", nodeID, nodeID).Scan(&endpoint); err != nil {
		writeError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}
	u := currentUser(r)
	cols, rows := termSize(r)
	s.termBridge(w, r, termOpen{endpoint: endpoint, op: "pty.root", payload: map[string]any{"cols": cols, "rows": rows}, auditTarget: "node", auditID: security.Itoa(nodeID),
		live: func() bool {
			// A server replaced while the shell is open: the guard stops new calls, this ends the open one.
			return s.sessionLive(sess.TokenHash, u.ID, `u.role='admin'`) && s.adminAddressOK(clientIP(r)) && s.Store.HeldBack(endpoint, "pty.root") == nil
		}})
}

// accountTerminalWS: the account's shell (normal or jailed), for its owner or an extra user with
// the terminal area. It gives the whole account: the area list says so.
func (s *Server) accountTerminalWS(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	sess := sessionFrom(r)
	if u == nil || sess == nil || u.Role != "account" {
		writeError(w, http.StatusForbidden, "forbidden", "The terminal is for the account owner's panel session")
		return
	}
	if !sameOrigin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "Cross-origin terminal request refused")
		return
	}
	accountID, ok := s.requireAccountFeature(w, r, "browser_terminal")
	if !ok {
		return
	}
	var username, home, endpoint string
	if err := s.Store.DB.QueryRow(`SELECT a.username,a.home_dir,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND a.status='active'`, accountID).Scan(&username, &home, &endpoint); err != nil {
		writeError(w, http.StatusForbidden, "forbidden", "The account is not active")
		return
	}
	limited := grantOf(r) != nil
	cols, rows := termSize(r)
	s.termBridge(w, r, termOpen{endpoint: endpoint, op: "pty.user", payload: map[string]any{"username": username, "homeDir": home, "cols": cols, "rows": rows}, auditTarget: "account", auditID: security.Itoa(accountID),
		live: func() bool {
			if !s.sessionLive(sess.TokenHash, u.ID, `u.role IN ('account','subuser')`) || !s.openerAddressOK(sess.TokenHash, clientIP(r)) {
				return false
			}
			if limited {
				if now, err := s.subuserGrant(u.ID); err != nil || now.accountID != accountID || !now.has("terminal") {
					return false
				}
			}
			features, err := s.effectiveFeatures(accountID)
			if err != nil || !features["browser_terminal"] {
				return false
			}
			var status string
			return s.Store.DB.QueryRow("SELECT status FROM accounts WHERE id=?", accountID).Scan(&status) == nil && status == "active"
		}})
}

// termBridge upgrades to a WebSocket and copies between the browser and the agent's pty
// until one side closes, access ends, or the idle or lifetime limit is reached. It audits
// the start and the end of the session, not the commands.
func (s *Server) termBridge(w http.ResponseWriter, r *http.Request, t termOpen) {
	u := currentUser(r)
	ip := clientIP(r)
	ws := websocket.Server{Handshake: func(*websocket.Config, *http.Request) error { return nil }, Handler: func(ws *websocket.Conn) {
		defer ws.Close()
		_ = ws.SetDeadline(time.Time{}) // the HTTP server's read/write timeouts must not cut the session
		ws.MaxPayloadBytes = 64 << 10
		conn, reader, err := s.Agent.Stream(t.endpoint, t.op, t.payload)
		if err != nil {
			_ = websocket.Message.Send(ws, []byte("\r\nTerminal unavailable: "+err.Error()+"\r\n"))
			return
		}
		defer conn.Close()
		started := time.Now()
		_ = s.Store.Audit(u.ID, u.Username, "terminal.open", t.auditTarget, t.auditID, map[string]any{"ip": ip, "op": t.op})
		var reason atomic.Value
		reason.Store("closed")
		var once sync.Once
		stop := func(why string) { once.Do(func() { reason.Store(why); conn.Close(); ws.Close() }) }
		defer func() {
			_ = s.Store.Audit(u.ID, u.Username, "terminal.close", t.auditTarget, t.auditID, map[string]any{"ip": ip, "op": t.op, "seconds": int(time.Since(started).Seconds()), "reason": reason.Load()})
		}()

		go func() { // shell output to the browser
			buf := make([]byte, 32<<10)
			for {
				n, err := reader.Read(buf)
				if n > 0 && websocket.Message.Send(ws, buf[:n]) != nil {
					break
				}
				if err != nil {
					break
				}
			}
			stop("shell exited")
		}()
		var lastInput atomic.Int64
		lastInput.Store(time.Now().UnixNano())
		done := make(chan struct{})
		defer close(done)
		go func() { // sign-out, access, idle and lifetime limits
			tick := time.NewTicker(termRecheck)
			defer tick.Stop()
			for {
				select {
				case <-done:
					return
				case <-tick.C:
					if !t.live() {
						_ = websocket.Message.Send(ws, []byte("\r\n[closed: access ended]\r\n"))
						stop("access ended")
						return
					}
					if time.Since(time.Unix(0, lastInput.Load())) > termIdle {
						_ = websocket.Message.Send(ws, []byte("\r\n[closed after 15 minutes without input]\r\n"))
						stop("idle")
						return
					}
					if time.Since(started) > termMaxLife {
						stop("time limit")
						return
					}
				}
			}
		}()
		for { // browser input to the shell
			var msg string
			if err := websocket.Message.Receive(ws, &msg); err != nil {
				break
			}
			if msg == "" {
				continue
			}
			switch msg[0] {
			case 'd':
				lastInput.Store(time.Now().UnixNano())
				if termFrame(conn, 'd', []byte(msg[1:])) != nil {
					stop("agent closed")
					return
				}
			case 'r':
				c, rr, ok := strings.Cut(msg[1:], ",")
				cn, e1 := strconv.Atoi(c)
				rn, e2 := strconv.Atoi(rr)
				if ok && e1 == nil && e2 == nil && cn > 0 && rn > 0 && cn < 65536 && rn < 65536 {
					body := make([]byte, 4)
					binary.BigEndian.PutUint16(body, uint16(cn))
					binary.BigEndian.PutUint16(body[2:], uint16(rn))
					_ = termFrame(conn, 'r', body)
				}
			}
		}
		stop("browser closed")
	}}
	ws.ServeHTTP(w, r)
}

// termFrame writes agent frames: type byte, 2-byte length, body (input is split at 65535 bytes).
func termFrame(conn net.Conn, kind byte, body []byte) error {
	for first := true; first || len(body) > 0; first = false {
		n := min(len(body), 65535)
		head := []byte{kind, 0, 0}
		binary.BigEndian.PutUint16(head[1:], uint16(n))
		if _, err := conn.Write(append(head, body[:n]...)); err != nil {
			return err
		}
		body = body[n:]
	}
	return nil
}

// sessionLive: the browser session still exists, is unexpired and its user is active. roleCond is a constant.
func (s *Server) sessionLive(tokenHash string, userID int64, roleCond string) bool {
	var n int
	err := s.Store.DB.QueryRow(`SELECT COUNT(*) FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.user_id=? AND s.expires_at > UTC_TIMESTAMP(3) AND u.status='active' AND `+roleCond, tokenHash, userID).Scan(&n)
	return err == nil && n > 0
}

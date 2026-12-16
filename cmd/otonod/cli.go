package main

// The command line: `otono api [-X METHOD] PATH [JSON]` as root calls
// the panel's own API at https://127.0.0.1:<port>/api/v1/PATH, so a script gets exactly the
// handlers, checks and audit entries the panel uses. Root reads the database address from
// /etc/otono/v3.env and makes a single-use admin token for the call (loopback only, 5
// minutes), which it deletes afterwards. /usr/local/bin/otono is a link to otonod.

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"database/sql"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"otonopanel/v3/internal/security"
)

const cliEnvFile = "/etc/otono/v3.env"

// runCLI handles `otonod api ...` and returns the process exit code.
func runCLI(args []string) int {
	fs := flag.NewFlagSet("api", flag.ContinueOnError)
	method := fs.String("X", "", "HTTP method (default GET, or POST when a body is given)")
	user := fs.String("user", "", "administrator the call runs as (default: the first active one)")
	idemKey := fs.String("key", "", "Idempotency-Key: a retry with the same key and request runs once (internal/api/idempotency.go)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: otono api [-X METHOD] [-user NAME] PATH [JSON | -]")
		fmt.Fprintln(os.Stderr, "  otono api accounts")
		fmt.Fprintln(os.Stderr, `  otono api -X POST accounts/7/action '{"action":"suspend","reason":"abuse"}'`)
		fmt.Fprintln(os.Stderr, "PATH is relative to /api/v1/. A body of - is read from standard input.")
	}
	if err := fs.Parse(args); err != nil || fs.NArg() < 1 || fs.NArg() > 2 {
		fs.Usage()
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "otono api: run as root")
		return 1
	}
	path := strings.TrimPrefix(strings.TrimPrefix(fs.Arg(0), "/"), "api/v1/")
	path = strings.TrimPrefix(path, "api/")
	if strings.Contains(path, "..") || strings.ContainsAny(path, " \r\n#") {
		fmt.Fprintln(os.Stderr, "otono api: bad path")
		return 2
	}
	var body []byte
	if fs.NArg() == 2 {
		if fs.Arg(1) == "-" {
			body, _ = io.ReadAll(io.LimitReader(os.Stdin, 16<<20))
		} else {
			body = []byte(fs.Arg(1))
		}
	}
	*method = strings.ToUpper(*method)
	if *method == "" {
		*method = http.MethodGet
		if body != nil {
			*method = http.MethodPost
		}
	}
	env := readEnvFile(cliEnvFile)
	db, err := sql.Open("mysql", env["OTONO_DB_DSN"])
	if err != nil || env["OTONO_DB_DSN"] == "" {
		fmt.Fprintln(os.Stderr, "otono api: no database address in", cliEnvFile)
		return 1
	}
	defer db.Close()
	var userID int64
	q := "SELECT id FROM users WHERE role='admin' AND status='active' ORDER BY id LIMIT 1"
	qargs := []any{}
	if *user != "" {
		q = "SELECT id FROM users WHERE role='admin' AND status='active' AND username=?"
		qargs = append(qargs, *user)
	}
	if err := db.QueryRow(q, qargs...).Scan(&userID); err != nil {
		fmt.Fprintln(os.Stderr, "otono api: no active administrator", *user)
		return 1
	}
	token := "otono_" + security.RandomToken(32)
	// Expiry in SQL: a Go time would depend on the DSN's loc setting.
	res, err := db.Exec(`INSERT INTO api_tokens(user_id,name,token_hash,scopes,ip_allowlist,expires_at) VALUES (?,?,?,?,?,UTC_TIMESTAMP(3) + INTERVAL 5 MINUTE)`,
		userID, "otono-cli", security.HashToken(token), "admin", "127.0.0.1,::1")
	if err != nil {
		fmt.Fprintln(os.Stderr, "otono api: token:", err)
		return 1
	}
	tokenID, _ := res.LastInsertId()
	defer db.Exec("DELETE FROM api_tokens WHERE id=?", tokenID)

	port := "2087"
	if _, p, err := net.SplitHostPort(env["OTONO_ADDR"]); err == nil && p != "" {
		port = p
	}
	scheme := "https"
	if env["OTONO_TLS"] == "0" {
		scheme = "http"
	}
	req, err := http.NewRequest(*method, scheme+"://127.0.0.1:"+port+"/api/v1/"+path, bytes.NewReader(body))
	if err != nil {
		fmt.Fprintln(os.Stderr, "otono api:", err)
		return 2
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if *idemKey != "" {
		req.Header.Set("Idempotency-Key", *idemKey)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	// Loopback to this server's own panel, usually with a self-signed certificate.
	client := &http.Client{Timeout: 12 * time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "otono api:", err)
		return 1
	}
	defer resp.Body.Close()
	_, _ = io.Copy(os.Stdout, resp.Body)
	fmt.Println()
	if resp.StatusCode >= 400 {
		fmt.Fprintln(os.Stderr, "otono api: HTTP", resp.StatusCode)
		return 1
	}
	return 0
}

// readEnvFile reads KEY=VALUE lines; comments and blank lines are skipped.
func readEnvFile(path string) map[string]string {
	env := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return env
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") {
			env[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return env
}

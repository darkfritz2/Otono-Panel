package main

// One-time sign-in to wp-admin (docs/APPS.md). The agent puts a small PHP file with a random name
// into the site, as the account user, and gives the panel the secret that opens it. The browser
// sends the secret in a form (POST), so it is in no address, access log or history. The file holds
// only the secret's SHA-256, the user and the end time. It deletes itself before WordPress loads:
// deleting works for one request only, so of two with the same secret one gets in.
// A file nobody opened is deleted after wpLoginTTL. The list of files is on disk (wpLoginDir), so
// an agent that restarts in between still deletes them (wpLoginHousekeeping).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const wpLoginTTL = time.Minute

var (
	wpLoginDir     = "/var/lib/otono/wp-login" // a variable for the tests
	wpLoginMu      sync.Mutex
	wpLoginURLPath = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)*/?$`)
)

// PHP 7.4 and later. The secret leaves $_POST before the site's own code runs. wp_login is the
// hook of a normal sign-in: a plugin that asks for a second factor still does.
const wpLoginPHP = `<?php
// Otono Panel: one-time sign-in to wp-admin. It deletes itself when used; the panel deletes it after a minute.
header( 'Cache-Control: no-store' );
header( 'Referrer-Policy: no-referrer' );
header( 'X-Robots-Tag: noindex' );
function otono_login_refuse() {
	http_response_code( 403 );
	header( 'Content-Type: text/plain; charset=utf-8' );
	echo 'This sign-in link was used already or is too old. Open wp-admin from the panel again.';
	exit;
}
$otono_token = $_POST['token'] ?? '';
$_POST       = array();
$_REQUEST    = array();
if ( 'POST' !== ( $_SERVER['REQUEST_METHOD'] ?? '' ) || ! is_string( $otono_token ) || ! hash_equals( '{HASH}', hash( 'sha256', $otono_token ) ) ) {
	otono_login_refuse();
}
unset( $otono_token );
ignore_user_abort( true );
if ( ! @unlink( __FILE__ ) || time() > {EXPIRES} ) {
	otono_login_refuse();
}
require __DIR__ . '/wp-load.php';
$otono_user = get_userdata( {USER} );
if ( ! $otono_user || is_multisite() || ! in_array( 'administrator', (array) $otono_user->roles, true ) ) {
	otono_login_refuse();
}
wp_set_current_user( $otono_user->ID );
wp_set_auth_cookie( $otono_user->ID, false );
do_action( 'wp_login', $otono_user->user_login, $otono_user );
wp_safe_redirect( admin_url() );
exit;
`

func wpLoginScript(token string, user int, expires time.Time) string {
	sum := sha256.Sum256([]byte(token))
	return strings.NewReplacer("{HASH}", hex.EncodeToString(sum[:]), "{USER}", strconv.Itoa(user), "{EXPIRES}", strconv.FormatInt(expires.Unix(), 10)).Replace(wpLoginPHP)
}

// wpLoginAddress is the address of file on the site. siteURL comes from the site's database, so
// its host must be one of the account's domains (hosts): the secret goes nowhere else.
func wpLoginAddress(siteURL, file string, hosts []string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(siteURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Port() != "" || !wpLoginURLPath.MatchString(u.Path) || strings.Contains(u.Path, "..") {
		return "", errors.New("the site's address in its settings cannot be used")
	}
	host := strings.ToLower(u.Hostname())
	for _, h := range hosts {
		if host == h || host == "www."+h {
			return u.Scheme + "://" + host + strings.TrimSuffix(u.Path, "/") + "/" + file, nil
		}
	}
	return "", errors.New("the site's own address (" + wpText(host, 100) + ") is not a domain of this account")
}

type wpLoginFile struct {
	Path    string    `json:"path"`
	Expires time.Time `json:"expires"`
}

// login makes the one-time file for one administrator of the site.
func (s wpSite) login(payload map[string]any) (map[string]any, error) {
	user := intValue(payload, "userId", 0)
	if user < 1 {
		return nil, errors.New("choose an administrator")
	}
	hosts := []string{}
	for _, item := range asList(payload["hosts"]) {
		if h, _ := item.(string); domainRE.MatchString(h) {
			hosts = append(hosts, h)
		}
	}
	var site struct {
		SiteURL string `json:"siteUrl"`
	}
	if err := s.script(40*time.Second, map[string]any{"action": "login", "user": user}, &site); err != nil {
		return nil, err
	}
	id, token := randomHexString(16), randomHexString(32)
	name := "otono-login-" + id + ".php"
	address, err := wpLoginAddress(site.SiteURL, name, hosts)
	if err != nil {
		return nil, err
	}
	file := filepath.Join(s.path, name)
	expires := time.Now().Add(wpLoginTTL)
	if err := wpLoginRemember(id, wpLoginFile{file, expires}); err != nil {
		return nil, err
	}
	if out, err := userRun(s.username, s.home, 10*time.Second, wpLoginScript(token, user, expires), nil, "/bin/sh", "-c", `set -C; cat > "$1"`, "sh", file); err != nil {
		wpLoginForget(id)
		return nil, errors.New("the sign-in file could not be written: " + wpText(lastLines(out, 1), 200))
	}
	time.AfterFunc(wpLoginTTL+time.Second, wpLoginHousekeeping)
	return map[string]any{"url": address, "token": token, "seconds": int(wpLoginTTL / time.Second)}, nil
}

// wpLoginRemember puts a file on the list before it exists, and deletes an earlier one of the
// same site: one open sign-in per site.
func wpLoginRemember(id string, f wpLoginFile) error {
	wpLoginMu.Lock()
	defer wpLoginMu.Unlock()
	if err := os.MkdirAll(wpLoginDir, 0700); err != nil {
		return err
	}
	wpLoginSweep(func(old wpLoginFile) bool { return filepath.Dir(old.Path) == filepath.Dir(f.Path) })
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(wpLoginDir, id+".json"), raw, 0600)
}

// wpLoginForget deletes one file now.
func wpLoginForget(id string) {
	wpLoginMu.Lock()
	defer wpLoginMu.Unlock()
	wpLoginDelete(filepath.Join(wpLoginDir, id+".json"), func(wpLoginFile) bool { return true })
}

// wpLoginHousekeeping deletes the sign-in files whose time is over. It runs at the agent's start,
// every minute, and right after each file's end.
func wpLoginHousekeeping() {
	wpLoginMu.Lock()
	defer wpLoginMu.Unlock()
	wpLoginSweep(func(f wpLoginFile) bool { return time.Now().After(f.Expires) })
}

func wpLoginSweep(due func(wpLoginFile) bool) {
	entries, _ := filepath.Glob(filepath.Join(wpLoginDir, "*.json"))
	for _, entry := range entries {
		wpLoginDelete(entry, due)
	}
}

func wpLoginDelete(entry string, due func(wpLoginFile) bool) {
	raw, err := os.ReadFile(entry)
	if err != nil {
		return
	}
	var f wpLoginFile
	if json.Unmarshal(raw, &f) != nil || !strings.HasPrefix(filepath.Base(f.Path), "otono-login-") {
		_ = os.Remove(entry) // a half-written entry: its file was never made
		return
	}
	if !due(f) {
		return
	}
	// As root, for a suspended account's closed home; removeNoFollow stays inside the home. A
	// failed delete is tried again for a day (the file itself is dead after its minute).
	if err := removeNoFollow(f.Path); err == nil || time.Since(f.Expires) > 24*time.Hour {
		_ = os.Remove(entry)
	}
}

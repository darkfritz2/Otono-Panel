package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestWordPressNames(t *testing.T) {
	for _, bad := range []string{"", "-all", "@prod", "../x", "a/b", "a b", "a\nb", "a;b"} {
		if wpSlugRE.MatchString(bad) || wpDirectorySlugRE.MatchString(bad) {
			t.Errorf("%q must not reach a command line", bad)
		}
	}
	for _, address := range []string{"https://evil.test/x.zip", "x.zip", "evil.test"} {
		if wpDirectorySlugRE.MatchString(address) {
			t.Errorf("%q is not a name in the directory", address)
		}
	}
	if !wpSlugRE.MatchString("My_Plugin.v2") || !wpDirectorySlugRE.MatchString("akismet") {
		t.Error("a usual name is refused")
	}
}

func TestWordPressAnswer(t *testing.T) {
	if got, ok := wpAnswer("Notice: x\nMARK{\"a\":1}MARK\nmore", "MARK"); !ok || got != `{"a":1}` {
		t.Errorf("got %q %v", got, ok)
	}
	for _, text := range []string{"", "no marks", "MARK{\"a\":1}"} {
		if _, ok := wpAnswer(text, "MARK"); ok {
			t.Errorf("%q has no whole answer", text)
		}
	}
	if got := wpText(" a\x1b[31m\u202eb\nc\xff ", 100); strings.ContainsAny(got, "\x1b\n\u202e") || strings.Contains(got, "\xff") {
		t.Errorf("control characters stay: %q", got)
	}
}

func TestWordPressInfoClean(t *testing.T) {
	info := wpInfo{Plugins: []wpPlugin{
		{Slug: "shop", Name: "Shop", Active: true},
		{Slug: "shop-pay", Name: "Shop Pay", Active: true, Requires: []string{"shop"}},
		{Slug: "shop-old", Name: "Shop Old", Requires: []string{"shop"}},
		{Slug: "--all", Name: strings.Repeat("x", 1000)},
	}}
	info.clean()
	if got := info.Plugins[0].RequiredBy; !reflect.DeepEqual(got, []string{"Shop Pay", "Shop Old"}) {
		t.Errorf("requiredBy = %v", got)
	}
	if got := info.activeNeeding("shop"); !reflect.DeepEqual(got, []string{"Shop Pay"}) {
		t.Errorf("only a switched-on plugin holds another one: %v", got)
	}
	if p := info.Plugins[3]; p.Manageable || len([]rune(p.Name)) > 123 { // and "..."
		t.Errorf("hostile plugin: %v, %d characters", p.Manageable, len(p.Name))
	}
	if raw, _ := json.Marshal(info); strings.Contains(string(raw), "null") {
		t.Error("the page gets null in place of an empty list")
	}
}

func TestWordPressLoginAddress(t *testing.T) {
	hosts := []string{"example.com"}
	for site, want := range map[string]string{
		"https://example.com":          "https://example.com/f.php",
		"http://www.Example.com/blog/": "http://www.example.com/blog/f.php",
	} {
		if got, err := wpLoginAddress(site, "f.php", hosts); err != nil || got != want {
			t.Errorf("%s: %q %v", site, got, err)
		}
	}
	for _, site := range []string{"https://evil.test", "https://example.com.evil.test", "https://example.com@evil.test", "https://evil.test/example.com",
		"javascript:alert(1)", "//example.com", "https://example.com:8443", "https://example.com/../x", "https://example.com/\"onload", ""} {
		if got, err := wpLoginAddress(site, "f.php", hosts); err == nil {
			t.Errorf("%q gives %q", site, got)
		}
	}
}

// testPHP is the PHP of the machine; every PHP text of the agent is checked with it.
func testPHP(t *testing.T) string {
	t.Helper()
	php, err := exec.LookPath("php")
	if err != nil {
		t.Skip("no PHP here")
	}
	return php
}

func TestWordPressPHPSyntax(t *testing.T) {
	php := testPHP(t)
	for name, code := range map[string]string{"script": "<?php" + wpScript, "maintenance": wpMaintenance, "rewrite": wpRewriteScript, "login": wpLoginScript("x", 1, time.Now())} {
		cmd := exec.Command(php, "-l")
		cmd.Stdin = strings.NewReader(code)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %s", name, out)
		}
	}
}

func TestWordPressRewrite(t *testing.T) {
	php, file := testPHP(t), filepath.Join(t.TempDir(), ".htaccess")
	text := "RewriteBase /\n# BEGIN WordPress\nRewriteBase /\nRewriteRule . /index.php [L]\n# END WordPress\n"
	if err := os.WriteFile(file, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(php, "--", file, "/", "/shop/")
	cmd.Stdin = strings.NewReader(wpRewriteScript)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	got, _ := os.ReadFile(file)
	if want := "RewriteBase /\n# BEGIN WordPress\nRewriteBase /shop/\nRewriteRule . /shop/index.php [L]\n# END WordPress\n"; string(got) != want {
		t.Errorf("got %s", got)
	}
}

// wpLoadStub is as much of WordPress as the sign-in file uses.
const wpLoadStub = `<?php
function get_userdata( $id ) { return 7 === $id ? (object) array( 'ID' => 7, 'user_login' => 'zz', 'roles' => array( 'administrator' ) ) : ( 8 === $id ? (object) array( 'ID' => 8, 'user_login' => 'reader', 'roles' => array( 'subscriber' ) ) : false ); }
function is_multisite() { return false; }
function wp_set_current_user( $id ) {}
function wp_set_auth_cookie( $id, $remember ) { setcookie( 'zzauth', (string) $id . ( isset( $_POST['token'] ) ? 'leak' : '' ) ); }
function do_action( ...$args ) {}
function admin_url() { return '/wp-admin/'; }
function wp_safe_redirect( $url ) { header( 'Location: ' . $url, true, 302 ); }
`

func TestWordPressLoginFile(t *testing.T) {
	php, dir := testPHP(t), t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "wp-load.php"), []byte(wpLoadStub), 0600); err != nil {
		t.Fatal(err)
	}
	server := exec.Command(php, "-S", "127.0.0.1:18637", "-t", dir)
	server.Env = append(os.Environ(), "PHP_CLI_SERVER_WORKERS=8") // real races
	server.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Kill(-server.Process.Pid, syscall.SIGKILL); _ = server.Wait() }()
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	const base = "http://127.0.0.1:18637/"
	for n := 0; ; n++ {
		if resp, err := client.Get(base); err == nil {
			resp.Body.Close()
			break
		} else if n == 50 {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	file := filepath.Join(dir, "f.php")
	put := func(user int, expires time.Time) {
		if err := os.WriteFile(file, []byte(wpLoginScript("secret", user, expires)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// open answers the status and the cookie of a sign-in, if there was one.
	open := func(token string) (int, string) {
		resp, err := client.PostForm(base+"f.php", url.Values{"token": {token}})
		if err != nil {
			t.Error(err)
			return 0, ""
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, resp.Header.Get("Set-Cookie")
	}
	soon := time.Now().Add(time.Minute)

	put(7, soon)
	if resp, err := client.Get(base + "f.php?token=secret"); err != nil || resp.StatusCode != 403 {
		t.Errorf("the secret in an address opens the site: %v %v", resp, err)
	}
	if code, cookie := open("wrong"); code != 403 || cookie != "" || !fileExists(file) {
		t.Errorf("wrong secret: %d %q; it must not use the link up", code, cookie)
	}
	if code, cookie := open("secret"); code != 302 || cookie != "zzauth=7" {
		t.Errorf("sign-in: %d %q", code, cookie)
	}
	if code, cookie := open("secret"); code == 302 || cookie != "" || fileExists(file) {
		t.Errorf("second use: %d %q", code, cookie)
	}
	put(7, time.Now().Add(-5*time.Second))
	if code, cookie := open("secret"); code != 403 || cookie != "" || fileExists(file) {
		t.Errorf("too late: %d %q", code, cookie)
	}
	put(8, soon)
	if code, cookie := open("secret"); code != 403 || cookie != "" {
		t.Errorf("not an administrator (any more): %d %q", code, cookie)
	}
	for round := 0; round < 5; round++ {
		put(7, soon)
		var wait sync.WaitGroup
		var mu sync.Mutex
		signedIn := 0
		for n := 0; n < 12; n++ {
			wait.Add(1)
			go func() {
				defer wait.Done()
				if _, cookie := open("secret"); cookie != "" {
					mu.Lock()
					signedIn++
					mu.Unlock()
				}
			}()
		}
		wait.Wait()
		if signedIn != 1 {
			t.Errorf("%d of 12 requests at once signed in", signedIn)
		}
	}
}

func TestWordPressLoginRegistry(t *testing.T) {
	keep := wpLoginDir
	defer func() { wpLoginDir = keep }()
	wpLoginDir = filepath.Join(t.TempDir(), "list")
	site, other := t.TempDir(), t.TempDir()
	add := func(dir, id string, expires time.Time) string {
		file := filepath.Join(dir, "otono-login-"+id+".php")
		if err := wpLoginRemember(id, wpLoginFile{file, expires}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, nil, 0600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	soon := time.Now().Add(time.Minute)
	first := add(site, "aa", soon)
	elsewhere := add(other, "bb", soon)
	second := add(site, "cc", soon)
	if fileExists(first) || !fileExists(elsewhere) || !fileExists(second) {
		t.Error("a new sign-in replaces the earlier one of the same site only")
	}
	old := add(t.TempDir(), "dd", time.Now().Add(-time.Second))
	// A damaged entry must not make the agent delete another file.
	victim := filepath.Join(site, "index.php")
	_ = os.WriteFile(victim, nil, 0600)
	raw, _ := json.Marshal(wpLoginFile{victim, time.Now().Add(-time.Hour)})
	_ = os.WriteFile(filepath.Join(wpLoginDir, "ee.json"), raw, 0600)
	wpLoginHousekeeping()
	if fileExists(old) || !fileExists(second) || !fileExists(victim) {
		t.Error("the sweep deletes the sign-in files whose time is over, and nothing else")
	}
	if left, _ := filepath.Glob(wpLoginDir + "/*"); len(left) != 2 {
		t.Errorf("entries left: %v", left)
	}
}

// wpStub stands in for WP-CLI and WordPress: options and plugins are in error_log of the site,
// a name that a copy takes along and a push leaves alone, as each does with a database;
// and "eval" runs the agent's own script against the functions it uses.
const wpStub = `<?php
$args = array();
$flags = array();
foreach ( array_slice( $argv, 1 ) as $a ) {
	if ( 0 === strpos( $a, '--path=' ) ) { define( 'ABSPATH', substr( $a, 7 ) . '/' ); }
	elseif ( 0 === strpos( $a, '--' ) ) { $flags[] = $a; }
	else { $args[] = $a; }
}
$state = json_decode( file_get_contents( ABSPATH . 'error_log' ), true );
function save() { global $state; file_put_contents( ABSPATH . 'error_log', json_encode( $state ) ); }
function stop( $text ) { fwrite( STDERR, "Error: $text\n" ); exit( 1 ); }
file_put_contents( ABSPATH . 'calls.log', fileowner( '/proc/self' ) . ' ' . json_encode( 'eval' === $args[0] ? array( 'eval' ) : $args ) . "\n", FILE_APPEND );
$config = ABSPATH . 'wp-config.php';
if ( 'config' === $args[0] ) {
	$text = file_get_contents( $config );
	$line = '/define\( *\'' . $args[2] . '\'.*\);\n/';
	if ( 'has' === $args[1] ) { exit( preg_match( $line, $text ) ? 0 : 1 ); }
	if ( 'get' === $args[1] ) { // as the real one: it runs the file, "has" only searches it
		echo "noise\n";
		require $config;
		fwrite( STDERR, str_repeat( 'PHP Deprecated: a long notice. ', 30 ) . "\n" );
		defined( $args[2] ) || stop( "The constant '{$args[2]}' is not defined in the 'wp-config.php' file." );
		echo json_encode( constant( $args[2] ) ), "\nPHP Deprecated: at the end\n";
		exit( 0 );
	}
	$value = in_array( '--raw', $flags, true ) ? $args[3] : var_export( $args[3], true );
	$text  = preg_replace( $line, '', $text );
	$text  = str_replace( "<?php\n", "<?php\ndefine( '{$args[2]}', $value );\n", $text );
	file_put_contents( $config, empty( $state['broken'] ) ? $text : '<?php syntax error (' );
	exit( 0 );
}
if ( 'db' === $args[0] ) { if ( 'import' === $args[1] ) { stream_get_contents( STDIN ); } exit( 0 ); } // an empty dump
echo "Notice: noise of the site\n";
require $config;
defined( 'WP_CONTENT_DIR' ) || define( 'WP_CONTENT_DIR', ABSPATH . 'wp-content' );
function is_multisite() { global $state; return $state['multisite']; }
function get_userdata( $id ) { global $state; foreach ( $state['users'] as $u ) { if ( $u['ID'] === $id ) { return (object) $u; } } return false; }
function get_users( $query ) { global $state; return array_map( function ( $u ) { return (object) $u; }, array_values( array_filter( $state['users'], function ( $u ) { return in_array( 'administrator', $u['roles'], true ); } ) ) ); }
function get_option( $k, $d = false ) { global $state; return $state['options'][ $k ] ?? $d; }
function get_site_option( $k, $d = false ) { return get_option( $k, $d ); }
function update_option( $k, $v ) { global $state; $state['options'][ $k ] = $v; save(); }
function update_site_option( $k, $v ) { update_option( $k, $v ); }
class ZZ_DB {
	public $prefix = 'wp_';
	function esc_like( $t ) { return addcslashes( $t, '_%' ); }
	function prepare( $q, ...$a ) { return $q; }
	function get_results( $q ) { return array( (object) array( 'name' => 'wp_options', 'bytes' => '10' ) ); }
}
$wpdb = new ZZ_DB();
function wp_upload_dir( $t, $create ) { return array( 'basedir' => WP_CONTENT_DIR . '/uploads' ); }
function get_plugins() { global $state; return $state['plugins']; }
function is_plugin_active( $f ) { global $state; return in_array( $f, $state['active'], true ); }
class ZZ_Theme { public $d; function __construct( $d ) { $this->d = $d; } function get( $k ) { return $this->d[ $k ] ?? ''; } }
function wp_get_themes() { global $state; return array_map( function ( $d ) { return new ZZ_Theme( $d ); }, $state['themes'] ); }
function get_site_transient( $k ) { global $state; return (object) array( 'response' => $state[ $k ] ?? array() ); }
function delete_site_transient( $k ) {}
function wp_version_check( $a, $b ) {}
function wp_update_plugins() {}
function wp_update_themes() {}
function _maybe_update_core() {}
function _maybe_update_plugins() {}
function _maybe_update_themes() {}
function get_core_updates() { return array( (object) array( 'response' => 'upgrade', 'version' => '9.9' ) ); }
function get_bloginfo( $k ) { return '9.8'; }
function wp_slash( $v ) { return addslashes( $v ); }
function wp_specialchars_decode( $v, $q ) { return htmlspecialchars_decode( $v, $q ); }
function wp_set_password( $p, $id ) { global $state; $state['passwordOf'] = $id; $state['passwordHash'] = hash( 'sha256', $p ); save(); }
class WP_Session_Tokens { static function get_instance( $id ) { return new self(); } function destroy_all() { global $state; $state['signedOut'] = true; save(); } }
switch ( 'eval' === $args[0] || 'search-replace' === $args[0] ? $args[0] : $args[0] . ' ' . $args[1] ) {
	case 'eval':
		eval( $args[1] );
		break;
	case 'plugin activate':
		foreach ( $state['plugins'] as $file => $p ) { if ( dirname( $file ) === $args[2] ) { $state['active'][] = $file; } }
		save();
		break;
	case 'plugin deactivate':
		if ( ! in_array( '--skip-plugins', $flags, true ) ) { stop( 'a broken plugin' ); }
		$state['active'] = array_values( array_filter( $state['active'], function ( $file ) use ( $args ) { return dirname( $file ) !== $args[2]; } ) );
		save();
		break;
	case 'plugin install':
		$state['plugins'][ $args[2] . '/main.php' ] = array( 'Name' => $args[2], 'Version' => '1' );
		save();
		break;
	case 'plugin update':
		@unlink( ABSPATH . '.maintenance' );
		break;
	case 'option update':
		update_option( $args[2], $args[3] );
		break;
	case 'search-replace':
	case 'cache flush':
	case 'core update-db':
		break;
	default:
		stop( 'the stub does not know ' . implode( ' ', $args ) );
}
`

// TestWordPressSite runs every operation as a real account user against wpStub. It needs a
// throwaway Linux user with a home in /home: OTONO_TEST_ACCOUNT=zzwp, as root.
func TestWordPressSite(t *testing.T) {
	username := os.Getenv("OTONO_TEST_ACCOUNT")
	if !strings.HasPrefix(username, "zz") {
		t.Skip("set OTONO_TEST_ACCOUNT to a throwaway zz user")
	}
	account, err := user.Lookup(username)
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	home := account.HomeDir
	site := filepath.Join(home, "public_html/zz-site")
	stub := filepath.Join(home, "zz-wp.php")
	oldBinary, oldDir := wpBinary, wpLoginDir
	wpBinary, wpLoginDir = stub, filepath.Join(t.TempDir(), "list")
	defer func() { wpBinary, wpLoginDir = oldBinary, oldDir }()
	const config = "<?php\ndefine( 'DB_NAME', 'zz_old' );\ndefine( 'DB_USER', 'zz_old' );\ndefine( 'DB_PASSWORD', '' );\ndefine( 'DB_HOST', 'localhost' );\ndefine( 'WP_HOME', 'https://zz.test/zz-site' );\n"
	const version = "<?php\n$wp_version = '9.8';\n"
	files := map[string]string{
		stub:                                                     wpStub,
		site + "/wp-config.php":                                  config,
		site + "/wp-includes/version.php":                        version,
		site + "/.htaccess":                                      "# BEGIN WordPress\nRewriteBase /zz-site/\nRewriteRule . /zz-site/index.php [L]\n# END WordPress\n",
		site + "/wp-admin/includes/plugin.php":                   "",
		site + "/wp-admin/includes/theme.php":                    "",
		site + "/wp-admin/includes/update.php":                   "",
		home + "/public_html/with space/wp-includes/version.php": version,
		home + "/public_html/with space/wp-config.php":           config,
		home + "/public_html/zz-bare/wp-includes/version.php":    version, // never set up
		site + "/error_log": `{"multisite":false,"options":{"siteurl":"https://zz.test/zz-site","home":"https://zz.test/zz-site","blogname":"ZZ &lt;b&gt;","stylesheet":"child","template":"base"},
			"users":[{"ID":7,"user_login":"admin","display_name":"A","user_email":"a@zz.test","roles":["administrator"]},{"ID":8,"user_login":"r","display_name":"R","user_email":"r@zz.test","roles":["subscriber"]}],
			"plugins":{"shop/main.php":{"Name":"Shop","Version":"1"},"pay/main.php":{"Name":"Pay","Version":"1","RequiresPlugins":"shop"},"lost/main.php":{"Name":"Lost","Version":"1","RequiresPlugins":"missing"}},
			"active":["shop/main.php","pay/main.php"],"themes":{"base":{"Name":"Base","Version":"1"},"child":{"Name":"Child","Version":"1"},"spare":{"Name":"Spare","Version":"1"}},
			"update_plugins":{"shop/main.php":{"new_version":"2"}}}`,
	}
	for file, text := range files {
		must(os.MkdirAll(filepath.Dir(file), 0755))
		must(os.WriteFile(file, []byte(text), 0644))
	}
	if out, err := exec.Command("chown", "-R", username+":", home).CombinedOutput(); err != nil {
		t.Fatalf("%s", out)
	}

	call := func(action string, values map[string]any) (map[string]any, error) {
		payload := map[string]any{"username": username, "homeDir": home, "path": "public_html/zz-site", "action": action}
		for k, v := range values {
			payload[k] = v
		}
		raw, _ := json.Marshal(payload) // as it comes over the socket
		payload = map[string]any{}
		_ = json.Unmarshal(raw, &payload)
		return wordpressSite(payload)
	}
	info := func() wpInfo {
		t.Helper()
		answer, err := call("info", nil)
		must(err)
		return answer["info"].(wpInfo)
	}
	works := func(action string, values map[string]any) {
		t.Helper()
		if _, err := call(action, values); err != nil {
			t.Errorf("%s: %v", action, err)
		}
	}
	refused := func(want, action string, values map[string]any) {
		t.Helper()
		if _, err := call(action, values); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", action, err, want)
		}
	}
	read := func(name string) string { raw, _ := os.ReadFile(filepath.Join(site, name)); return string(raw) }

	i := info()
	if i.Version != "9.8" || i.CoreUpdate != "9.9" || i.AutoCore != "minor" || i.AutoPlugins != "off" || len(i.Admins) != 1 || i.Admins[0].Login != "admin" {
		t.Fatalf("info: %+v", i)
	}
	if p, _ := i.plugin("shop"); p.Update != "2" || !p.Active || !reflect.DeepEqual(p.RequiredBy, []string{"Pay"}) {
		t.Errorf("shop: %+v", p)
	}
	if !i.Themes[0].Parent || !i.Themes[1].Active {
		t.Errorf("themes: %+v", i.Themes)
	}
	if uid := strings.Fields(read("calls.log"))[0]; uid != account.Uid {
		t.Errorf("the site's PHP ran as uid %s", uid)
	}

	refused("needed by Pay", "plugin-off", map[string]any{"name": "shop"})
	refused("needs the plugin missing", "plugin-on", map[string]any{"name": "lost"})
	refused("switch Pay off first", "plugin-delete", map[string]any{"name": "pay"})
	refused("no such plugin", "plugin-off", map[string]any{"name": "other"})
	refused("invalid plugin", "plugin-off", map[string]any{"name": "--all"})
	refused("invalid", "plugin-install", map[string]any{"name": "evil.zip"})
	works("plugin-off", map[string]any{"name": "pay"}) // its own code is broken: the second try skips it
	if p, _ := info().plugin("pay"); p.Active {
		t.Error("pay is still on")
	}
	works("plugin-on", map[string]any{"name": "pay"})
	refused("uses this theme", "theme-delete", map[string]any{"name": "child"})
	refused("built on this one", "theme-delete", map[string]any{"name": "base"})

	works("auto", map[string]any{"core": "off", "plugins": "all", "themes": ""})
	works("plugin-install", map[string]any{"name": "fresh", "enable": true})
	if i = info(); i.AutoCore != "off" || i.AutoPlugins != "all" || i.AutoThemes != "off" {
		t.Errorf("automatic updates: %s %s %s", i.AutoCore, i.AutoPlugins, i.AutoThemes)
	}
	if p, _ := i.plugin("fresh"); !p.Active {
		t.Error("fresh is not on")
	}

	secret := randomHexString(8)
	typed := `zz'"\ ` + secret
	refused("not an administrator", "password", map[string]any{"userId": 8, "password": typed})
	refused("12 to 200", "password", map[string]any{"userId": 7, "password": "short"})
	works("password", map[string]any{"userId": 7, "password": typed})
	if state := read("error_log"); !strings.Contains(state, `"passwordOf":7`) || !strings.Contains(state, `"signedOut":true`) || strings.Contains(read("calls.log"), secret) {
		t.Error("the password was not set, or is in a command line")
	} else if sum := sha256.Sum256([]byte(strings.NewReplacer(`\`, `\\`, `'`, `\'`, `"`, `\"`).Replace(typed))); !strings.Contains(state, hex.EncodeToString(sum[:])) {
		t.Error("wp-login.php would refuse this password: it compares the escaped form")
	}

	works("debug", map[string]any{"enable": true})
	if i = info(); !i.Debug || i.DebugDisplay || !wpDebugLogRE.MatchString(i.DebugLog) {
		t.Errorf("debug: %v %v %s", i.Debug, i.DebugDisplay, i.DebugLog)
	}
	works("file-editor", map[string]any{"enable": false})
	if i = info(); i.FileEditor {
		t.Error("the file editor is still on")
	}
	before, state := read("wp-config.php"), read("error_log")
	must(os.WriteFile(site+"/error_log", []byte(strings.Replace(state, "{", `{"broken":true,`, 1)), 0644))
	if _, err := call("debug", map[string]any{"enable": false}); err == nil || read("wp-config.php") != before {
		t.Errorf("a wp-config.php that breaks the site stays: %v", err)
	}
	must(os.WriteFile(site+"/error_log", []byte(state), 0644))

	must(os.Chmod(site+"/wp-config.php", 0666))
	if answer, _ := call("info", nil); answer["configWritable"] != true {
		t.Error("wp-config.php 0666 is not reported")
	}
	works("config-mode", nil)
	if answer, _ := call("info", nil); answer["configWritable"] != false {
		t.Error("config-mode changed nothing")
	}

	works("maintenance", map[string]any{"enable": true})
	works("plugin-update", map[string]any{"name": "shop"}) // WordPress deletes the file at the end of an update
	if answer, _ := call("info", nil); answer["maintenance"] != true {
		t.Error("the update ended the maintenance mode")
	}
	works("maintenance", map[string]any{"enable": false})
	if fileExists(site + "/.maintenance") {
		t.Error(".maintenance stays")
	}

	refused("not an administrator", "login", map[string]any{"userId": 8, "hosts": []string{"zz.test"}})
	refused("not a domain of this account", "login", map[string]any{"userId": 7, "hosts": []string{"other.test"}})
	answer, err := call("login", map[string]any{"userId": 7, "hosts": []string{"zz.test"}})
	must(err)
	made, _ := filepath.Glob(site + "/otono-login-*.php")
	if len(made) != 1 || answer["url"] != "https://zz.test/zz-site/"+filepath.Base(made[0]) || strings.Contains(read(filepath.Base(made[0])), answer["token"].(string)) {
		t.Fatalf("login: %v %v", made, answer["url"])
	}
	if stat, _ := os.Stat(made[0]); strconv.Itoa(int(stat.Sys().(*syscall.Stat_t).Uid)) != account.Uid {
		t.Error("the sign-in file is not the account's, so it could not delete itself")
	}

	found, err := wordpressScan(map[string]any{"username": username, "homeDir": home, "roots": []any{"public_html"}})
	must(err)
	if list := found["sites"].([]map[string]any); len(list) != 1 || list[0]["path"] != "public_html/zz-site" || found["skipped"] != 1 {
		t.Errorf("scan: %v", found)
	}

	manage := map[string]any{"username": username, "homeDir": home, "path": "public_html/zz-site", "action": "staging", "domain": "zzcopy.test",
		"target": "public_html/zz-copy", "targetRoot": "public_html/zz-copy", "scheme": "http", "clone": true}
	t.Run("copy refused", func(t *testing.T) {
		copyDir := filepath.Join(home, "public_html/zz-copy")
		must(os.Symlink(site, copyDir))
		if _, err := wordpressManage(manage); err == nil || !strings.Contains(err.Error(), "is a link") {
			t.Errorf("a linked target: %v", err)
		}
		must(os.Remove(copyDir))
		must(os.Symlink(home+"/public_html/zz-bare", site+"/uploads"))
		if _, err := wordpressManage(manage); err == nil || !strings.Contains(err.Error(), "outside it") {
			t.Errorf("a link out of the site: %v", err)
		}
		must(os.Remove(site + "/uploads"))
		original := read("wp-config.php")
		must(os.WriteFile(site+"/more.php", []byte("<?php\ndefine( 'WP_CONTENT_DIR', dirname( __DIR__ ) . '/zz-bare' );\n"), 0644))
		for _, set := range []string{
			`'WP_CONTENT_DIR', ABSPATH . '../zz-bare'`,               // outside
			`'WP_CONTENT_DIR', ABSPATH . 'wp-content/../../zz-bare'`, // outside, written to look inside
			`'WP_CONTENT_DIR', '` + site + `/wp-content'`,            // inside, but the original's
			`'UPLOADS', '../zz-bare'`,
			`'ZZ', 1 ); require( __DIR__ . '/more.php'`, // set in an included file
		} {
			must(os.WriteFile(site+"/wp-config.php", []byte(strings.Replace(original, "<?php\n", "<?php\ndefine( "+set+" );\n", 1)), 0644))
			if _, err := wordpressManage(manage); err == nil || !strings.Contains(err.Error(), "to a folder outside the site") {
				t.Errorf("%s: %v", set, err)
			}
		}
		must(os.WriteFile(site+"/wp-config.php", []byte(original), 0644))
		if left, _ := os.ReadDir(copyDir); len(left) > 0 || !fileExists(home+"/public_html/zz-bare/wp-includes/version.php") {
			t.Errorf("after a refused copy: %v", left)
		}
		must(os.MkdirAll(site+"/wp-content", 0755))
		must(os.WriteFile(site+"/wp-content/object-cache.php", nil, 0644))
		must(os.Symlink("wp-config.php", site+"/inside")) // a link within the site is fine
	})
	t.Run("clone", func(t *testing.T) {
		copyDir := filepath.Join(home, "public_html/zz-copy")
		// A content folder of another name, and uploads that lead back to the original.
		original := read("wp-config.php")
		before = strings.Replace(original, "<?php\n", "<?php\ndefine( 'WP_CONTENT_DIR', ABSPATH . 'content' );\n", 1)
		must(os.WriteFile(site+"/wp-config.php", []byte(before), 0644))
		must(os.Rename(site+"/wp-content", site+"/content"))
		must(os.WriteFile(site+"/error_log", []byte(strings.Replace(read("error_log"), `"options":{`, `"options":{"upload_path":"..\/zz-site\/up",`, 1)), 0644))
		if out, err := exec.Command("chown", "-hR", username+":", site).CombinedOutput(); err != nil { // the account writes here below
			t.Fatalf("%s", out)
		}
		result, err := wordpressManage(manage)
		if err != nil {
			t.Fatal(err)
		}
		database, _ := result["dbName"].(string)
		if !strings.HasPrefix(database, "wpstg_zz") {
			t.Fatalf("database %q in %v", database, reflect.ValueOf(result).MapKeys())
		}
		defer dropAppDatabase(database)
		raw, _ := os.ReadFile(copyDir + "/wp-config.php")
		for want, there := range map[string]bool{database: true, "zz_old": false, "'WP_HOME', 'http://zzcopy.test'": true, "'WP_DEBUG', false": true} {
			if strings.Contains(string(raw), want) != there {
				t.Errorf("wp-config.php of the copy: %q should be there: %v", want, there)
			}
		}
		if fileExists(copyDir+"/content/object-cache.php") || !fileExists(site+"/content/object-cache.php") {
			t.Error("the copy would share the live site's object cache")
		}
		if raw, _ := os.ReadFile(copyDir + "/error_log"); !strings.Contains(string(raw), `"upload_path":""`) {
			t.Error("uploads of the copy would go to the original")
		}
		rules, _ := os.ReadFile(copyDir + "/.htaccess")
		if !strings.Contains(string(rules), "RewriteBase /\n") || !strings.Contains(string(rules), "RewriteRule . /index.php") {
			t.Errorf(".htaccess of the copy: %s", rules)
		}
		if left, _ := filepath.Glob(copyDir + "/otono-login-*"); len(left) > 0 || strings.TrimSuffix(result["url"].(string), "/") != "http://zzcopy.test" {
			t.Errorf("copy: %v %v", left, result["url"])
		}
		if read("wp-config.php") != before {
			t.Error("the original's wp-config.php changed")
		}

		// The copy goes back over the original, and the undo takes that back.
		push := map[string]any{"username": username, "homeDir": home, "path": "public_html/zz-copy", "target": "public_html/zz-site", "what": "files"}
		as := func(file, text string) {
			t.Helper()
			if _, err := userRun(username, home, time.Minute, text, nil, "/bin/bash", "-c", `mkdir -p "${1%/*}" && cat > "$1"`, "bash", file); err != nil {
				t.Fatal(err)
			}
		}
		as(site+"/content/plugins/gone/a.php", "live")
		as(site+"/content/uploads/own.jpg", "live")
		as(copyDir+"/content/plugins/fresh/a.php", "copy")
		as(copyDir+"/zz.php", "copy")
		rulesBefore := read(".htaccess")
		if _, err := wordpressPush(push); err != nil {
			t.Fatal(err)
		}
		if read("wp-config.php") != before || read("zz.php") != "copy" || read("content/plugins/fresh/a.php") != "copy" || fileExists(site+"/content/plugins/gone/a.php") || read("content/uploads/own.jpg") != "live" || fileExists(site+"/.maintenance") {
			t.Error("the live site after the push is not as it should be")
		}
		if read(".htaccess") != rulesBefore {
			t.Errorf(".htaccess after the push: %s", read(".htaccess"))
		}
		push["path"], push["what"] = "public_html/zz-site", "undo"
		if _, err := wordpressPush(push); err != nil {
			t.Fatal(err)
		}
		if fileExists(site+"/zz.php") || fileExists(site+"/content/plugins/fresh") || read("content/plugins/gone/a.php") != "live" || read("wp-config.php") != before || fileExists(site+"/.maintenance") {
			t.Error("the live site after the undo is not as it was")
		}
		if _, err := wordpressPush(push); err == nil || !strings.Contains(err.Error(), "no push to undo") {
			t.Errorf("a second undo: %v", err)
		}
	})

	state = read("error_log")
	must(os.WriteFile(site+"/error_log", []byte(strings.Replace(state, `"multisite":false`, `"multisite":true`, 1)), 0644))
	if !info().Multisite {
		t.Error("multisite is not shown")
	}
	for _, action := range []string{"plugin-on", "theme-on", "password", "auto", "debug", "login", "maintenance", "plugin-install"} {
		refused("multisite", action, map[string]any{"name": "shop", "userId": 7, "password": typed, "enable": true})
	}
}

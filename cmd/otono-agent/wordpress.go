package main

// WordPress manager (docs/APPS.md): finds the WordPress sites of an account, reads one site's
// state, and changes it (plugins, themes, users, automatic updates, debug and maintenance mode).
// The one-time sign-in is in wordpress_login.go, the staging copy in software.go.
//
// Everything a site prints or stores is the customer's, or an intruder's. Its PHP runs only as
// the account user, in the account's limits, with a time and an output limit (userRun); what
// comes back is read into typed fields, cut to length and cleaned. Secrets travel on stdin.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"otonopanel/v3/internal/phprt"
)

// wpBinary is WP-CLI; a variable so that tests can put a stub there.
var wpBinary = "/usr/local/bin/wp"

// The WP-CLI release the panel installs. A new one: change the three together.
const (
	wpCLIVersion = "3.0.1"
	wpCLIURL     = "https://github.com/wp-cli/wp-cli/releases/download/v3.0.1/wp-cli-3.0.1.phar"
	wpCLISHA256  = "9fa301a5a49818abc77f5a0c70656978487cefc53150c1abc3ac2562d733a161"
)

var (
	// wpSlugRE: the folder name of a plugin or theme already on the site. It goes into a command
	// line: no leading "-" (an option) or "@" (a WP-CLI alias), no "/" or spaces.
	wpSlugRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$`)
	// wpDirectorySlugRE: a name in the wordpress.org directory. Without a dot or a colon it
	// cannot be an address or a zip file, which WP-CLI would install too.
	wpDirectorySlugRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,99}$`)
	wpDebugLogRE      = regexp.MustCompile(`/wp-content/debug-[0-9a-f]{16}\.log$`)
)

// wpSite is one WordPress folder of an account and the PHP its website runs on.
type wpSite struct {
	username, home, path, php string
	deadline                  time.Time // zero: none; see within
}

// wpWait is how long the page waits for one change. otonod closes the answer after 60 s; what is
// left covers wpCheckWait and putting an old wp-config.php back (10 s).
const (
	wpWait      = 35 * time.Second
	wpCheckWait = 12 * time.Second // the look at the site after wp-config.php changed
)

var errWPSlow = errors.New("WordPress did not answer in time")

// within cuts a time limit to what is left of the whole operation.
func (s wpSite) within(limit time.Duration) time.Duration {
	if s.deadline.IsZero() {
		return limit
	}
	return max(min(limit, time.Until(s.deadline)), time.Second)
}

type wpPlugin struct {
	Slug       string   `json:"slug"`
	Name       string   `json:"name"`
	Version    string   `json:"version"`
	Active     bool     `json:"active"`
	Update     string   `json:"update"`
	Requires   []string `json:"requires"`
	RequiredBy []string `json:"requiredBy"` // names of the plugins that need it
	Manageable bool     `json:"manageable"` // false: its folder name is not one the panel passes on
}

type wpTheme struct {
	Slug       string `json:"slug"`
	Name       string `json:"name"`
	Version    string `json:"version"`
	Active     bool   `json:"active"`
	Parent     bool   `json:"parent"` // the active theme is built on it
	Update     string `json:"update"`
	Manageable bool   `json:"manageable"`
}

type wpAdmin struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

// wpInfo is what wpScript's "info" action prints.
type wpInfo struct {
	Version      string     `json:"version"`
	CoreUpdate   string     `json:"coreUpdate"`
	SiteURL      string     `json:"siteUrl"`
	Home         string     `json:"home"`
	Title        string     `json:"title"`
	Multisite    bool       `json:"multisite"`
	Debug        bool       `json:"debug"`
	DebugDisplay bool       `json:"debugDisplay"`
	DebugLog     string     `json:"debugLog"`
	FileEditor   bool       `json:"fileEditor"`
	AutoCore     string     `json:"autoCore"`     // off, minor, all
	AutoConstant bool       `json:"autoConstant"` // wp-config.php sets WP_AUTO_UPDATE_CORE
	AutoPlugins  string     `json:"autoPlugins"`  // off, some, all
	AutoThemes   string     `json:"autoThemes"`
	AutoBlocked  string     `json:"autoBlocked"` // the constant that turns every automatic update off
	CronOff      bool       `json:"cronOff"`
	Plugins      []wpPlugin `json:"plugins"`
	Themes       []wpTheme  `json:"themes"`
	Admins       []wpAdmin  `json:"admins"`
}

// wpScript runs inside WordPress ("wp eval"). It reads one JSON request from stdin and prints one
// JSON answer between two marks, so that notices the site prints around it do no harm. It uses
// WordPress's own functions; --skip-plugins leaves the options themselves readable.
const wpScript = `
$in   = json_decode( (string) stream_get_contents( STDIN ), true );
$say  = function ( $value ) use ( $in ) {
	echo "\n" . $in['mark'] . json_encode( $value, JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR ) . $in['mark'] . "\n";
};
require_once ABSPATH . 'wp-admin/includes/plugin.php';
require_once ABSPATH . 'wp-admin/includes/theme.php';
require_once ABSPATH . 'wp-admin/includes/update.php';
$multi = is_multisite();
$admin = function ( $id ) {
	$user = get_userdata( (int) $id );
	return $user && in_array( 'administrator', (array) $user->roles, true ) ? $user : null;
};
$auto_list = function ( $kind ) { return (array) get_site_option( 'auto_update_' . $kind, array() ); };
$names     = function ( $kind ) { return 'plugins' === $kind ? array_keys( get_plugins() ) : array_map( 'strval', array_keys( wp_get_themes() ) ); };
$auto      = function ( $kind ) use ( $auto_list, $names ) {
	$all = $names( $kind );
	$on  = array_intersect( $all, $auto_list( $kind ) );
	return ! $on ? 'off' : ( count( $on ) === count( $all ) ? 'all' : 'some' );
};

if ( 'info' === $in['action'] ) {
	if ( ! empty( $in['refresh'] ) ) {
		wp_version_check( array(), true );
		delete_site_transient( 'update_plugins' );
		delete_site_transient( 'update_themes' );
		wp_update_plugins();
		wp_update_themes();
	} else { // each asks wordpress.org at most every 12 hours
		_maybe_update_core();
		_maybe_update_plugins();
		_maybe_update_themes();
	}
	$core = '';
	foreach ( (array) get_core_updates() as $offer ) {
		if ( is_object( $offer ) && 'upgrade' === $offer->response ) {
			$core = (string) $offer->version;
			break;
		}
	}
	$offers  = get_site_transient( 'update_plugins' );
	$plugins = array();
	foreach ( get_plugins() as $file => $plugin ) {
		$offer     = isset( $offers->response[ $file ] ) ? (object) $offers->response[ $file ] : null;
		$plugins[] = array(
			'slug'     => false !== strpos( $file, '/' ) ? dirname( $file ) : basename( $file, '.php' ),
			'name'     => (string) $plugin['Name'],
			'version'  => (string) $plugin['Version'],
			'active'   => is_plugin_active( $file ),
			'update'   => $offer && isset( $offer->new_version ) ? (string) $offer->new_version : '',
			'requires' => array_values( array_filter( array_map( 'trim', explode( ',', isset( $plugin['RequiresPlugins'] ) ? (string) $plugin['RequiresPlugins'] : '' ) ) ) ),
		);
	}
	$offers = get_site_transient( 'update_themes' );
	$themes = array();
	foreach ( wp_get_themes() as $slug => $theme ) {
		$offer    = isset( $offers->response[ $slug ] ) ? (array) $offers->response[ $slug ] : array();
		$themes[] = array(
			'slug'    => (string) $slug,
			'name'    => (string) $theme->get( 'Name' ),
			'version' => (string) $theme->get( 'Version' ),
			'active'  => (string) $slug === get_option( 'stylesheet' ),
			'parent'  => (string) $slug === get_option( 'template' ) && get_option( 'template' ) !== get_option( 'stylesheet' ),
			'update'  => isset( $offer['new_version'] ) ? (string) $offer['new_version'] : '',
		);
	}
	$admins = array();
	foreach ( get_users( array( 'role' => 'administrator', 'orderby' => 'ID', 'number' => 100 ) ) as $user ) {
		$admins[] = array( 'id' => (int) $user->ID, 'login' => (string) $user->user_login, 'name' => (string) $user->display_name, 'email' => (string) $user->user_email );
	}
	$mode = 'off';
	if ( defined( 'WP_AUTO_UPDATE_CORE' ) ) {
		$mode = 'minor' === WP_AUTO_UPDATE_CORE ? 'minor' : ( in_array( WP_AUTO_UPDATE_CORE, array( false, 'false' ), true ) ? 'off' : 'all' );
	} elseif ( 'enabled' === get_site_option( 'auto_update_core_major', 'unset' ) ) {
		$mode = 'all';
	} elseif ( 'enabled' === get_site_option( 'auto_update_core_minor', 'enabled' ) ) {
		$mode = 'minor';
	}
	$on      = function ( $name ) { return defined( $name ) && constant( $name ) && 'false' !== constant( $name ); };
	$blocked = $on( 'AUTOMATIC_UPDATER_DISABLED' ) ? 'AUTOMATIC_UPDATER_DISABLED' : ( $on( 'DISALLOW_FILE_MODS' ) ? 'DISALLOW_FILE_MODS' : '' );
	$log     = defined( 'WP_DEBUG_LOG' ) ? WP_DEBUG_LOG : false;
	$say( array(
		'version'      => (string) get_bloginfo( 'version' ),
		'coreUpdate'   => $core,
		'siteUrl'      => (string) get_option( 'siteurl' ),
		'home'         => (string) get_option( 'home' ),
		'title'        => wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES ), // stored escaped
		'multisite'    => $multi,
		'debug'        => $on( 'WP_DEBUG' ),
		'debugDisplay' => $on( 'WP_DEBUG' ) && $on( 'WP_DEBUG_DISPLAY' ),
		'debugLog'     => is_string( $log ) && ! in_array( strtolower( $log ), array( '1', '0', '', 'true', 'false' ), true ) ? $log : ( $on( 'WP_DEBUG_LOG' ) ? WP_CONTENT_DIR . '/debug.log' : '' ),
		'fileEditor'   => ! $on( 'DISALLOW_FILE_EDIT' ) && ! $on( 'DISALLOW_FILE_MODS' ),
		'autoCore'     => $mode,
		'autoConstant' => defined( 'WP_AUTO_UPDATE_CORE' ),
		'autoPlugins'  => $auto( 'plugins' ),
		'autoThemes'   => $auto( 'themes' ),
		'autoBlocked'  => $blocked,
		'cronOff'      => $on( 'DISABLE_WP_CRON' ),
		'plugins'      => $plugins,
		'themes'       => $themes,
		'admins'       => $admins,
	) );
	return;
}
if ( $multi ) {
	$say( array( 'error' => 'multisite' ) );
	return;
}
if ( 'login' === $in['action'] ) {
	$say( $admin( $in['user'] ) ? array( 'siteUrl' => (string) get_option( 'siteurl' ) ) : array( 'error' => 'not an administrator of this site' ) );
} elseif ( 'password' === $in['action'] ) {
	$user = $admin( $in['user'] );
	if ( ! $user ) {
		$say( array( 'error' => 'not an administrator of this site' ) );
		return;
	}
	// wp-login.php checks the form's password with its quotes and backslashes escaped.
	wp_set_password( wp_slash( $in['password'] ), $user->ID );
	WP_Session_Tokens::get_instance( $user->ID )->destroy_all();
	$say( array( 'ok' => true ) );
} elseif ( 'auto' === $in['action'] ) {
	if ( '' !== $in['core'] ) {
		update_site_option( 'auto_update_core_minor', 'off' === $in['core'] ? 'disabled' : 'enabled' );
		update_site_option( 'auto_update_core_major', 'all' === $in['core'] ? 'enabled' : 'disabled' );
	}
	foreach ( array( 'plugins', 'themes' ) as $kind ) {
		if ( '' !== $in[ $kind ] ) {
			update_site_option( 'auto_update_' . $kind, 'all' === $in[ $kind ] ? $names( $kind ) : array() );
		}
	}
	$say( array( 'ok' => true ) );
} elseif ( 'installed' === $in['action'] ) { // a new plugin or theme joins the automatic updates when all the others have them
	$list   = $auto_list( $in['kind'] );
	$others = array();
	$new    = array();
	foreach ( $names( $in['kind'] ) as $name ) {
		if ( $name === $in['slug'] || 0 === strpos( $name, $in['slug'] . '/' ) || $name === $in['slug'] . '.php' ) {
			$new[] = $name;
		} else {
			$others[] = $name;
		}
	}
	if ( $others && ! array_diff( $others, $list ) ) {
		update_site_option( 'auto_update_' . $in['kind'], array_values( array_unique( array_merge( $list, $new ) ) ) );
	}
	$say( array( 'ok' => true ) );
} elseif ( 'moved' === $in['action'] ) { // a copy: both addresses become its own
	$uploads = (string) get_option( 'upload_path' );
	if ( false !== strpos( $uploads, '..' ) ) { // it may lead back to the original's files
		update_option( 'upload_path', '' );
	} elseif ( 0 === strpos( $uploads . '/', $in['from'] . '/' ) ) {
		update_option( 'upload_path', rtrim( ABSPATH, '/' ) . substr( $uploads, strlen( $in['from'] ) ) );
	} elseif ( 0 === strpos( $uploads, '/' ) ) {
		update_option( 'upload_path', '' ); // WordPress's own folder
	}
	update_option( 'siteurl', $in['url'] );
	update_option( 'home', $in['url'] );
	$say( array( 'ok' => true ) );
} elseif ( 'push' === $in['action'] ) { // what wordpress_push.go must know of a site
	global $wpdb;
	$keep = array();
	foreach ( array( 'siteurl', 'home', 'blog_public', 'upload_path', 'upload_url_path' ) as $name ) {
		$keep[ $name ] = (string) get_option( $name, '' );
	}
	$tables = array();
	foreach ( $wpdb->get_results( $wpdb->prepare( "SELECT table_name AS name, data_length + index_length AS bytes FROM information_schema.tables WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE' AND table_name LIKE %s", $wpdb->esc_like( $wpdb->prefix ) . '%' ) ) as $table ) {
		$tables[] = array( 'name' => (string) $table->name, 'bytes' => (int) $table->bytes );
	}
	$uploads = wp_upload_dir( null, false );
	$say( array( 'db' => (string) DB_NAME, 'prefix' => (string) $wpdb->prefix, 'uploads' => (string) $uploads['basedir'], 'keep' => $keep, 'tables' => $tables ) );
} elseif ( 'pushed' === $in['action'] ) { // the live site's own settings, over those of the copy
	foreach ( $in['keep'] as $name => $value ) {
		update_option( $name, $value );
	}
	$say( array( 'ok' => true ) );
} else { // "check": a site the panel may change
	$say( array( 'ok' => true ) );
}
`

// wpMaintenance is the .maintenance file WordPress looks for. WordPress ignores one older than 10
// minutes, so the time is always now; sign-in and wp-admin stay open for the owner.
const wpMaintenance = `<?php
// Otono Panel: maintenance mode. Switch it off in the panel, or delete this file.
$upgrading = ( 'cli' === PHP_SAPI || preg_match( '~/(wp-admin/.*|wp-login\.php|otono-login-[0-9a-f]{32}\.php)$~', (string) ( $_SERVER['SCRIPT_NAME'] ?? '' ) ) ) ? 0 : time();
`

var errWPMultisite = errors.New("this is a WordPress network (multisite): the panel shows and updates it; manage the rest in its own network admin")

// wpSiteOf checks the account and the folder of a WordPress operation.
func wpSiteOf(payload map[string]any) (wpSite, error) {
	username, home, path, err := accountPath(payload, "path")
	if err != nil {
		return wpSite{}, err
	}
	s := wpSite{username: username, home: home, path: path, php: wpPHP(str(payload, "phpVersion"), str(payload, "engine"))}
	if s.config() == "" {
		return wpSite{}, errors.New("no WordPress installation in this folder")
	}
	if !fileExists(wpBinary) {
		return wpSite{}, errors.New("the WordPress tools (WP-CLI) are not installed on this server; the administrator installs them on the WordPress page")
	}
	return s, nil
}

// wpPHP is the PHP of the website itself: a plugin update is picked by the PHP version that asks
// for it, so another one could install a release the site cannot run.
func wpPHP(version, engine string) string {
	for _, handler := range []string{phprt.HandlerFor(engine, version), phprt.FPM} {
		if rt, err := phprt.Get(version, handler); err == nil && fileExists(rt.CLI) {
			return rt.CLI
		}
	}
	return "/usr/bin/php"
}

// config is the site's wp-config.php, or "". WordPress also takes one from the folder above, when
// that folder is not a WordPress of its own.
func (s wpSite) config() string {
	regular := func(path string) bool {
		info, err := os.Lstat(path)
		return err == nil && info.Mode().IsRegular()
	}
	if file := filepath.Join(s.path, "wp-config.php"); regular(file) {
		return file
	}
	up := filepath.Dir(s.path)
	if file := filepath.Join(up, "wp-config.php"); (up == s.home || strings.HasPrefix(up, s.home+"/")) && regular(file) && !regular(filepath.Join(up, "wp-settings.php")) {
		return file
	}
	return ""
}

// command is the WP-CLI command line, without the site's plugins unless loaded, and never with
// its theme.
func (s wpSite) command(loaded bool, args ...string) []string {
	// WordPress itself asks for 256 MB in wp-admin; the account's own limit still holds.
	full := []string{s.php, "-d", "memory_limit=512M", wpBinary, "--path=" + s.path, "--skip-themes"}
	if !loaded {
		full = append(full, "--skip-plugins")
	}
	return append(full, args...)
}

func (s wpSite) env() []string {
	return []string{"WP_CLI_CACHE_DIR=" + filepath.Join(s.home, ".wp-cli-cache")}
}

// wp runs one WP-CLI command; an error holds its last lines.
func (s wpSite) wp(loaded bool, timeout time.Duration, args ...string) (string, error) {
	timeout = s.within(timeout)
	out, err := userRun(s.username, s.home, timeout, "", s.env(), s.command(loaded, args...)...)
	if errors.Is(err, errRunTimeout) {
		return out, errWPSlow
	}
	if err != nil {
		return out, errors.New(wpText(lastLines(out, 3), 400))
	}
	return out, nil
}

// wpFolderConstants are the folders wp-config.php may set by hand.
var wpFolderConstants = []string{"WP_CONTENT_DIR", "WP_PLUGIN_DIR", "WPMU_PLUGIN_DIR", "UPLOADS"}

// folderConstant reads one of wpFolderConstants, relative to the site, or "" when it is not set.
// "config get" runs wp-config.php and the files it includes, but not WordPress, so nothing of that
// folder is loaded ("config has" only searches the text). Any answer but these two is an error.
func (s wpSite) folderConstant(name string) (string, error) {
	out, err := s.wp(false, 10*time.Second, "config", "get", name, "--type=constant", "--format=json")
	if err != nil {
		if strings.Contains(out, "Error: The constant '"+name+"' is not defined in the ") {
			return "", nil
		}
		return "", fmt.Errorf("wp-config.php could not be read: %w", err)
	}
	var folder string
	found := false
	for _, line := range strings.Split(out, "\n") { // PHP may print notices around the value
		found = json.Unmarshal([]byte(line), &folder) == nil || found
	}
	if !found {
		return "", fmt.Errorf("wp-config.php sets %s in an unusual way", name)
	}
	if name == "UPLOADS" { // the only one that is relative to the site
		if folder == "" {
			return "", nil
		}
		folder = filepath.Join(s.path, folder)
	}
	rel, inside := strings.CutPrefix(filepath.Clean(folder), s.path+"/")
	if !inside {
		return "", fmt.Errorf("wp-config.php sets %s to a folder outside the site, or as a full path (write it with ABSPATH): the copy would share it", name)
	}
	return rel, nil
}

// script runs wpScript with one request and reads its answer into out.
func (s wpSite) script(timeout time.Duration, request map[string]any, out any) error {
	secret, err := randomSecret()
	if err != nil {
		return err
	}
	mark := "otono-" + secret
	request["mark"] = mark
	raw, err := json.Marshal(request)
	if err != nil {
		return err
	}
	timeout = s.within(timeout)
	text, err := userRun(s.username, s.home, timeout, string(raw), s.env(), s.command(false, "eval", wpScript)...)
	answer, ok := wpAnswer(text, mark)
	if !ok {
		if errors.Is(err, errRunTimeout) {
			return errWPSlow
		}
		if _, hasPassword := request["password"]; hasPassword {
			return errors.New("WordPress did not answer; open the site to see whether it works") // its output could repeat the request
		}
		return fmt.Errorf("WordPress did not answer: %s", wpText(lastLines(text, 3), 400))
	}
	var problem struct{ Error string }
	if json.Unmarshal([]byte(answer), &problem) == nil && problem.Error != "" {
		if problem.Error == "multisite" {
			return errWPMultisite
		}
		return errors.New(wpText(problem.Error, 200))
	}
	if json.Unmarshal([]byte(answer), out) != nil {
		return errors.New("WordPress gave an answer the panel cannot read")
	}
	return nil
}

// wpAnswer is the text between the two marks.
func wpAnswer(text, mark string) (string, bool) {
	_, rest, ok := strings.Cut(text, mark)
	if !ok {
		return "", false
	}
	answer, _, ok := strings.Cut(rest, mark)
	return answer, ok
}

// wpText makes a text of the site safe to pass on: one line of at most n characters.
func wpText(text string, n int) string {
	text = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) { // Cf: invisible and direction marks
			return ' '
		}
		return r
	}, strings.ToValidUTF8(text, "?"))
	return truncateRunes(strings.TrimSpace(text), n)
}

// info reads the site's state.
func (s wpSite) info(timeout time.Duration, refresh bool) (wpInfo, error) {
	var info wpInfo
	if err := s.script(timeout, map[string]any{"action": "info", "refresh": refresh}, &info); err != nil {
		return info, err
	}
	info.clean()
	return info, nil
}

// clean cuts every field to a sane size and works out which plugin needs which.
func (i *wpInfo) clean() {
	for _, field := range []*string{&i.Version, &i.CoreUpdate, &i.AutoCore, &i.AutoPlugins, &i.AutoThemes, &i.AutoBlocked} {
		*field = wpText(*field, 40)
	}
	for _, field := range []*string{&i.SiteURL, &i.Home, &i.Title, &i.DebugLog} {
		*field = wpText(*field, 300)
	}
	// append to an empty list: JSON null becomes [].
	i.Plugins = append([]wpPlugin{}, i.Plugins[:min(len(i.Plugins), 500)]...)
	i.Themes = append([]wpTheme{}, i.Themes[:min(len(i.Themes), 200)]...)
	i.Admins = append([]wpAdmin{}, i.Admins[:min(len(i.Admins), 100)]...)
	needed := map[string][]string{}
	for n := range i.Plugins {
		p := &i.Plugins[n]
		p.Manageable = wpSlugRE.MatchString(p.Slug)
		p.Slug, p.Name, p.Version, p.Update = wpText(p.Slug, 100), wpText(p.Name, 120), wpText(p.Version, 40), wpText(p.Update, 40)
		if p.Name == "" {
			p.Name = p.Slug
		}
		p.Requires = append([]string{}, p.Requires[:min(len(p.Requires), 20)]...)
		for k := range p.Requires {
			p.Requires[k] = wpText(p.Requires[k], 100)
			needed[p.Requires[k]] = append(needed[p.Requires[k]], p.Name)
		}
	}
	for n := range i.Plugins {
		i.Plugins[n].RequiredBy = append([]string{}, needed[i.Plugins[n].Slug]...)
	}
	for n := range i.Themes {
		t := &i.Themes[n]
		t.Manageable = wpSlugRE.MatchString(t.Slug)
		t.Slug, t.Name, t.Version, t.Update = wpText(t.Slug, 100), wpText(t.Name, 120), wpText(t.Version, 40), wpText(t.Update, 40)
	}
	for n := range i.Admins {
		a := &i.Admins[n]
		a.Login, a.Name, a.Email = wpText(a.Login, 100), wpText(a.Name, 120), wpText(a.Email, 200)
	}
}

func (i wpInfo) plugin(slug string) (wpPlugin, bool) {
	for _, p := range i.Plugins {
		if p.Slug == slug {
			return p, true
		}
	}
	return wpPlugin{}, false
}

// activeNeeding names the switched-on plugins that need slug.
func (i wpInfo) activeNeeding(slug string) []string {
	names := []string{}
	for _, p := range i.Plugins {
		for _, r := range p.Requires {
			if p.Active && r == slug {
				names = append(names, p.Name)
			}
		}
	}
	return names
}

// wordpressSite is the "wordpress.site" operation: one action on one site.
func wordpressSite(payload map[string]any) (map[string]any, error) {
	s, err := wpSiteOf(payload)
	if err != nil {
		return nil, err
	}
	action, name := str(payload, "action"), str(payload, "name")
	if action == "info" { // only reads: it does not wait for, or block, a running job
		info, err := s.info(45*time.Second, boolValue(payload, "refresh"))
		if err != nil {
			return nil, err
		}
		return map[string]any{"info": info, "maintenance": s.maintenance() != "", "configWritable": s.configWritable(), "pushedAt": s.pushedAt()}, nil
	}
	if (strings.HasPrefix(action, "plugin-") || strings.HasPrefix(action, "theme-")) && !wpSlugRE.MatchString(name) {
		return nil, errors.New("invalid plugin or theme name")
	}
	unlock, err := lockAccount(s.username)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if !strings.HasSuffix(action, "-install") && !strings.HasSuffix(action, "-update") { // those are jobs
		s.deadline = time.Now().Add(wpWait)
	}
	done := map[string]any{"ok": true}
	switch action {
	case "login":
		return s.login(payload)
	case "plugin-on", "plugin-off", "plugin-delete":
		return done, s.changePlugin(action, name)
	case "theme-on", "theme-delete":
		return done, s.changeTheme(action, name)
	case "plugin-install", "theme-install", "plugin-update", "theme-update":
		kind, verb, _ := strings.Cut(action, "-")
		return done, s.extension(payload, kind, verb, name, boolValue(payload, "enable"))
	case "password":
		password := str(payload, "password")
		if n := len([]rune(password)); n < 12 || n > 200 || strings.ContainsFunc(password, unicode.IsControl) {
			return nil, errors.New("the password must have 12 to 200 characters")
		}
		return done, s.script(40*time.Second, map[string]any{"action": "password", "user": intValue(payload, "userId", 0), "password": password}, &struct{}{})
	case "auto":
		return done, s.setAuto(str(payload, "core"), str(payload, "plugins"), str(payload, "themes"))
	case "debug", "file-editor":
		return done, s.setSwitch(action, boolValue(payload, "enable"))
	case "maintenance":
		if err := s.script(30*time.Second, map[string]any{"action": "check"}, &struct{}{}); err != nil && boolValue(payload, "enable") {
			return nil, err // switching it off also works on a broken site
		}
		return done, s.setMaintenance(boolValue(payload, "enable"))
	case "config-mode":
		if out, err := userRun(s.username, s.home, 10*time.Second, "", nil, "/usr/bin/chmod", "go-w", "--", s.config()); err != nil {
			return nil, fmt.Errorf("wp-config.php: %s", wpText(lastLines(out, 1), 200))
		}
		return done, nil
	}
	return nil, errors.New("unknown WordPress action")
}

// changePlugin switches a plugin on or off, or deletes it.
func (s wpSite) changePlugin(action, slug string) error {
	info, err := s.info(15*time.Second, false)
	if err != nil {
		return err
	}
	if info.Multisite {
		return errWPMultisite
	}
	p, found := info.plugin(slug)
	if !found {
		return errors.New("the site has no such plugin")
	}
	if action != "plugin-on" {
		if needing := info.activeNeeding(slug); len(needing) > 0 {
			return fmt.Errorf("%s is needed by %s: switch that off first", p.Name, strings.Join(needing, ", "))
		}
	}
	switch action {
	case "plugin-on":
		for _, r := range p.Requires {
			if q, ok := info.plugin(r); !ok || !q.Active {
				return fmt.Errorf("%s needs the plugin %s: install it and switch it on first", p.Name, r)
			}
		}
		// With the other plugins loaded, as in wp-admin: a plugin may look for them as it starts.
		_, err = s.wp(true, 30*time.Second, "plugin", "activate", slug)
	case "plugin-off":
		// Loaded, the plugin can tidy up after itself. A broken one, the usual reason to switch it
		// off here, stops WordPress; then it goes without being asked.
		if _, err = s.wp(true, 15*time.Second, "plugin", "deactivate", slug); err != nil {
			_, err = s.wp(false, 15*time.Second, "plugin", "deactivate", slug)
		}
	case "plugin-delete":
		if p.Active {
			return fmt.Errorf("switch %s off first", p.Name)
		}
		_, err = s.wp(false, 30*time.Second, "plugin", "uninstall", slug) // like Delete in wp-admin: its data goes too
	}
	return err
}

// changeTheme makes a theme the site's, or deletes one that is not in use.
func (s wpSite) changeTheme(action, slug string) error {
	info, err := s.info(15*time.Second, false)
	if err != nil {
		return err
	}
	if info.Multisite {
		return errWPMultisite
	}
	for _, t := range info.Themes {
		if t.Slug != slug {
			continue
		}
		if action == "theme-on" {
			_, err = s.wp(true, 30*time.Second, "theme", "activate", slug)
			return err
		}
		if t.Active {
			return errors.New("the site uses this theme: choose another one first")
		}
		if t.Parent {
			return errors.New("the site's theme is built on this one, so it must stay")
		}
		_, err = s.wp(false, 30*time.Second, "theme", "delete", slug)
		return err
	}
	return errors.New("the site has no such theme")
}

// extension installs a plugin or theme from the wordpress.org directory, or updates one. It runs
// as a job: a download can take minutes.
func (s wpSite) extension(payload map[string]any, kind, verb, slug string, enable bool) error {
	if verb == "update" {
		defer s.keepMaintenance()()
		jobStep(payload, "updating %s", slug)
		_, err := s.wp(false, 8*time.Minute, kind, "update", slug)
		return err
	}
	if !wpDirectorySlugRE.MatchString(slug) {
		return errors.New("invalid name in the WordPress directory")
	}
	if err := s.script(40*time.Second, map[string]any{"action": "check"}, &struct{}{}); err != nil {
		return err
	}
	jobStep(payload, "downloading %s", slug)
	if _, err := s.wp(false, 6*time.Minute, kind, "install", slug); err != nil {
		return err
	}
	if err := s.script(40*time.Second, map[string]any{"action": "installed", "kind": kind + "s", "slug": slug}, &struct{}{}); err != nil {
		return fmt.Errorf("installed, but its automatic updates were not set: %w", err)
	}
	if enable {
		jobStep(payload, "switching %s on", slug)
		if _, err := s.wp(true, time.Minute, kind, "activate", slug); err != nil {
			return fmt.Errorf("installed, but not switched on: %w", err)
		}
	}
	return nil
}

// setAuto sets WordPress's own automatic updates; an empty value leaves that part as it is.
func (s wpSite) setAuto(core, plugins, themes string) error {
	if core != "" && core != "off" && core != "minor" && core != "all" {
		return errors.New("core must be off, minor or all")
	}
	for _, v := range []string{plugins, themes} {
		if v != "" && v != "off" && v != "all" {
			return errors.New("plugins and themes must be off or all")
		}
	}
	info, err := s.info(15*time.Second, false)
	if err != nil {
		return err
	}
	if info.Multisite {
		return errWPMultisite
	}
	if info.AutoBlocked != "" && (core == "minor" || core == "all" || plugins == "all" || themes == "all") {
		return fmt.Errorf("wp-config.php turns every automatic update off (%s)", info.AutoBlocked)
	}
	if err := s.script(10*time.Second, map[string]any{"action": "auto", "core": core, "plugins": plugins, "themes": themes}, &struct{}{}); err != nil {
		return err
	}
	if core != "" && info.AutoConstant { // the constant wins over the setting, so it follows
		args := map[string][]string{"off": {"false", "--raw"}, "all": {"true", "--raw"}, "minor": {"minor"}}[core]
		return s.setConfig([][]string{append([]string{"WP_AUTO_UPDATE_CORE"}, args...)}, func(i wpInfo) bool { return i.AutoCore == core })
	}
	return nil
}

// setSwitch turns debug mode, or the file editor of wp-admin, on or off in wp-config.php.
func (s wpSite) setSwitch(name string, on bool) error {
	info, err := s.info(15*time.Second, false)
	if err != nil {
		return err
	}
	if info.Multisite {
		return errWPMultisite
	}
	if name == "file-editor" {
		return s.setConfig([][]string{{"DISALLOW_FILE_EDIT", fmt.Sprint(!on), "--raw"}}, func(i wpInfo) bool { return i.FileEditor == on })
	}
	sets := [][]string{{"WP_DEBUG", fmt.Sprint(on), "--raw"}}
	if on {
		// Errors go to a file whose name nobody can guess, not to the visitors: the usual
		// wp-content/debug.log is open to everyone.
		log := info.DebugLog
		if !strings.HasPrefix(log, s.path+"/") || !wpDebugLogRE.MatchString(log) {
			secret, err := randomSecret()
			if err != nil {
				return err
			}
			log = filepath.Join(s.path, "wp-content", "debug-"+secret[:16]+".log")
		}
		sets = [][]string{{"WP_DEBUG_LOG", log}, {"WP_DEBUG_DISPLAY", "false", "--raw"}, sets[0]}
	}
	return s.setConfig(sets, func(i wpInfo) bool { return i.Debug == on && !i.DebugDisplay })
}

// setConfig sets constants in wp-config.php and checks that the site still answers and has them;
// otherwise the old file goes back.
func (s wpSite) setConfig(sets [][]string, check func(wpInfo) bool) error {
	file := s.config()
	stat, err := os.Lstat(file)
	if err != nil {
		return errors.New("wp-config.php is gone")
	}
	old, err := userRead(s.username, file)
	if err != nil {
		return err
	}
	for _, set := range sets {
		// These commands edit the file without starting WordPress. They write it in place.
		if _, err = s.wp(false, 5*time.Second, append([]string{"config", "set", "--type=constant"}, set...)...); err != nil {
			break
		}
	}
	if err == nil {
		// Its own time: with the rest of a slow change's, a good change would be taken back.
		var info wpInfo
		last := s
		last.deadline = time.Now().Add(wpCheckWait)
		if info, err = last.info(wpCheckWait, false); err == nil && !check(info) {
			err = errors.New("wp-config.php sets this in an unusual way; change it there by hand")
		}
	}
	if err != nil {
		if back := userWrite(s.username, file, string(old), fmt.Sprintf("%04o", stat.Mode().Perm())); back != nil {
			return fmt.Errorf("%w; the old wp-config.php could not be put back: %v", err, back)
		}
	}
	return err
}

// configWritable reports a wp-config.php that others than its owner may change.
func (s wpSite) configWritable() bool {
	info, err := os.Lstat(s.config())
	return err == nil && info.Mode().Perm()&0022 != 0
}

// maintenance is the site's .maintenance file when the panel wrote it, or "".
func (s wpSite) maintenance() string {
	raw, err := readNoFollow(filepath.Join(s.path, ".maintenance"))
	if err != nil || !strings.Contains(string(raw), "Otono Panel: maintenance mode") {
		return ""
	}
	return string(raw)
}

func (s wpSite) setMaintenance(on bool) error {
	file := filepath.Join(s.path, ".maintenance")
	if on {
		return userWrite(s.username, file, wpMaintenance, "0644")
	}
	if out, err := userRun(s.username, s.home, 10*time.Second, "", nil, "/usr/bin/rm", "-f", "--", file); err != nil {
		return fmt.Errorf("maintenance mode: %s", wpText(lastLines(out, 1), 200))
	}
	return nil
}

// keepMaintenance returns a func that puts the maintenance mode back: an update uses the same
// file and deletes it at its end.
func (s wpSite) keepMaintenance() func() {
	if s.maintenance() == "" {
		return func() {}
	}
	return func() { _ = s.setMaintenance(true) }
}

// wordpressScan is the "wordpress.scan" operation: the WordPress folders below the account's
// document roots (payload roots, relative to the home). The versions are read as text.
func wordpressScan(payload map[string]any) (map[string]any, error) {
	roots := []string{}
	var username, home string
	for _, item := range asList(payload["roots"]) {
		rel, _ := item.(string)
		user, dir, abs, err := accountPath(map[string]any{"username": payload["username"], "homeDir": payload["homeDir"], "root": rel}, "root")
		if err != nil {
			return nil, err
		}
		username, home = user, dir
		roots = append(roots, abs)
	}
	if len(roots) == 0 {
		return map[string]any{"sites": []any{}, "skipped": 0}, nil
	}
	args := append([]string{"/usr/bin/find", "-P"}, roots...)
	args = append(args, "-maxdepth", "7", "-name", "node_modules", "-prune", "-o", "-type", "f", "-path", "*/wp-includes/version.php", "-print0")
	// A folder find may not read gives an error; the rest of the list still counts.
	out, err := userRun(username, home, 40*time.Second, "", nil, args...)
	if errors.Is(err, errRunTimeout) && out == "" {
		return nil, errors.New("the search took too long")
	}
	seen, sites, skipped := map[string]bool{}, []map[string]any{}, 0
	for _, file := range strings.Split(out, "\x00") {
		root, ok := strings.CutSuffix(file, "/wp-includes/version.php")
		if !ok || seen[root] || !strings.HasPrefix(root, home+"/") {
			continue
		}
		seen[root] = true
		rel := strings.TrimPrefix(root, home+"/")
		if !appRootRE.MatchString(rel) || strings.Contains(rel, "..") {
			skipped++
			continue
		}
		install, ok := wordpressInventory(root)
		if !ok || (wpSite{username: username, home: home, path: root}).config() == "" {
			continue // only the program's files, not set up
		}
		if len(sites) == 200 {
			break
		}
		sites = append(sites, map[string]any{"path": rel, "version": install.Version})
	}
	sort.Slice(sites, func(a, b int) bool { return sites[a]["path"].(string) < sites[b]["path"].(string) })
	return map[string]any{"sites": sites, "skipped": skipped}, nil
}

// wordpressCLI is the "wordpress.cli" operation: is WP-CLI there (status), or install the pinned
// release (install, started by an administrator).
func wordpressCLI(payload map[string]any) (map[string]any, error) {
	if str(payload, "action") == "install" {
		if !dnfMu.TryLock() { // a package installation takes minutes; the page waits one
			return nil, errors.New("another installation is running on the server; try again when it is done")
		}
		defer dnfMu.Unlock()
		if err := wpCLIInstall(); err != nil {
			return nil, err
		}
	}
	status := map[string]any{"installed": false, "current": false, "version": wpCLIVersion}
	if file, err := os.Open(wpBinary); err == nil {
		defer file.Close()
		hash := sha256.New()
		if _, err := io.Copy(hash, file); err == nil {
			status["installed"], status["current"] = true, hex.EncodeToString(hash.Sum(nil)) == wpCLISHA256
		}
	}
	return status, nil
}

func wpCLIInstall() error {
	// 45 s: the panel's own answer must leave within a minute.
	client := &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) > 5 {
			return errors.New("the download redirects away from https")
		}
		return nil
	}}
	resp, err := client.Get(wpCLIURL)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != wpCLISHA256 {
		return errors.New("checksum mismatch: the download is not the pinned WP-CLI release")
	}
	temp := wpBinary + ".otono-tmp"
	if err := os.WriteFile(temp, raw, 0755); err != nil {
		return err
	}
	defer os.Remove(temp)
	if err := os.Chmod(temp, 0755); err != nil { // the agent's umask takes the others' rights away
		return err
	}
	if err := os.Rename(temp, wpBinary); err != nil {
		return err
	}
	_ = exec.Command("restorecon", wpBinary).Run()
	return nil
}

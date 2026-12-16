package main

// The admin editor for the Apache and Dovecot includes (config.file) writes files root's
// services read. Apache runs piped logs, RewriteMap programs and SSLPassPhraseDialog as
// root, opens log, cache and socket paths as root and loads any module; Dovecot runs
// service executables and checkpassword programs and reads "<file" values as root. So a
// stolen admin session could become root through a free-text editor. configContentSafe
// accepts only tuning directives (an allow-list) so that cannot happen; anything else is
// changed on the server as root.

import (
	"fmt"
	"regexp"
	"strings"
)

// Apache directives the editor accepts: timeouts, limits, workers, headers, compression,
// caching headers and TLS protocol/cipher choices. None takes a program or a path.
var apacheAllowed = map[string]bool{
	"timeout": true, "keepalive": true, "keepalivetimeout": true, "maxkeepaliverequests": true,
	"requestreadtimeout": true, "gracefulshutdowntimeout": true,
	"limitrequestbody": true, "limitrequestfields": true, "limitrequestfieldsize": true, "limitrequestline": true,
	"limitxmlrequestbody": true,
	"startservers":        true, "minsparethreads": true, "maxsparethreads": true, "minspareservers": true, "maxspareservers": true,
	"serverlimit": true, "threadlimit": true, "threadsperchild": true, "maxrequestworkers": true,
	"maxconnectionsperchild": true, "listenbacklog": true,
	"servertokens": true, "serversignature": true, "traceenable": true, "hostnamelookups": true,
	"fileetag": true, "enablesendfile": true, "enablemmap": true, "adddefaultcharset": true, "loglevel": true,
	"header": true, "requestheader": true, "setenvif": true, "setenvifnocase": true, "browsermatch": true,
	"addtype": true, "addencoding": true, "addcharset": true, "addoutputfilterbytype": true,
	"deflatecompressionlevel": true, "expiresactive": true, "expiresbytype": true, "expiresdefault": true,
	"protocols": true, "protocolshonororder": true, "h2direct": true, "h2push": true,
	"sslprotocol": true, "sslciphersuite": true, "sslhonorcipherorder": true, "sslcompression": true,
	"sslsessiontickets": true, "sslusestapling": true, "sslstaplingrespondertimeout": true, "sslsessioncachetimeout": true,
	"ifmodule": true, "/ifmodule": true,
}

// Dovecot settings the editor accepts. mail_plugins loads only from Dovecot's root-owned
// module folder, so it stays.
var dovecotAllowed = map[string]bool{
	"protocols": true, "mail_max_userip_connections": true, "mail_plugins": true, "mail_fsync": true, "mmap_disable": true,
	"mail_max_keyword_length": true, "mail_debug": true, "verbose_proctitle": true, "login_greeting": true,
	"auth_mechanisms": true, "disable_plaintext_auth": true, "auth_failure_delay": true, "auth_verbose": true, "auth_debug": true,
	"auth_cache_size": true, "auth_cache_ttl": true, "auth_cache_negative_ttl": true,
	"imap_idle_notify_interval": true, "imap_max_line_length": true, "imap_client_workarounds": true, "imap_capability": true,
	"pop3_client_workarounds": true, "pop3_uidl_format": true, "recipient_delimiter": true,
	"lda_mailbox_autocreate": true, "lda_mailbox_autosubscribe": true, "quota_full_tempfail": true,
	"ssl_min_protocol": true, "ssl_cipher_list": true, "ssl_prefer_server_ciphers": true,
}

// Dovecot sections the editor accepts: per-protocol settings only.
var dovecotSection = regexp.MustCompile(`^protocol\s+(imap|pop3|lmtp|lda)\s*\{$`)

// postfixRootRisk reports Postfix parameters that move what master runs as root (the
// *_directory family: master execs daemons from daemon_directory), who it runs as, where it
// writes as root, or let mail run commands or write files.
// shortcut: Postfix stays a deny-list because its tuning set is large; it goes through
// postconf -e (one validated value per key, no includes), which narrows what a value can do.
func postfixRootRisk(key string) bool {
	switch key {
	case "mail_owner", "setgid_group", "default_privs", "import_environment", "export_environment",
		"debugger_command", "local_command_shell", "allow_mail_to_commands", "allow_mail_to_files",
		"mailbox_command", "mailbox_command_maps", "alias_maps", "alias_database", "forward_path",
		"maillog_file", "maillog_file_prefixes", "maillog_file_rotate_suffix", "postlog_service_name",
		"multi_instance_directories", "alternate_config_directories":
		return true
	}
	return strings.HasSuffix(key, "_directory") || strings.HasSuffix(key, "_path") || strings.HasSuffix(key, "_command")
}

// configContentSafe returns an error naming the first refused line.
func configContentSafe(target, content string) error {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	// A line ending in "\" is joined with the next before parsing, which could rebuild a
	// refused name from two harmless halves: not allowed here.
	if strings.Contains(content, "\\\n") {
		return fmt.Errorf(`line continuations (a line ending in \) are not allowed in this editor`)
	}
	for n, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var ok bool
		switch target {
		case "apache":
			ok = apacheLineOK(line)
		case "dovecot":
			ok = dovecotLineOK(line)
		}
		if !ok {
			return fmt.Errorf("line %d is not one of the tuning settings this editor accepts (change it on the server as root): %.80s", n+1, line)
		}
	}
	return nil
}

func apacheLineOK(line string) bool {
	// ${VAR} and mod_macro's @param are expanded before parsing.
	if strings.ContainsAny(line, "$@`") {
		return false
	}
	fields := strings.Fields(strings.TrimPrefix(line, "<"))
	if len(fields) == 0 {
		return false
	}
	return apacheAllowed[strings.ToLower(strings.TrimSuffix(fields[0], ">"))]
}

func dovecotLineOK(line string) bool {
	if line == "}" || dovecotSection.MatchString(line) {
		return true
	}
	key, value, isSetting := strings.Cut(line, "=")
	if !isSetting {
		return false
	}
	value = strings.TrimSpace(value)
	// "<file" reads a file as root; $VAR and %{...} expand other settings and environment.
	if strings.ContainsAny(value, "<$%`") {
		return false
	}
	return dovecotAllowed[strings.ToLower(strings.TrimSpace(key))]
}

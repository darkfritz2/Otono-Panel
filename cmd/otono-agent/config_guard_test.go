package main

import "testing"

func TestConfigContentSafe(t *testing.T) {
	cases := []struct {
		target, content string
		ok              bool
	}{
		{"apache", "Timeout 120\nKeepAlive On\nHeader always set X-Frame-Options SAMEORIGIN\n", true},
		{"apache", "<IfModule mod_ssl.c>\nSSLProtocol all -SSLv3\n</IfModule>\n", true},
		{"apache", "ErrorLog logs/extra_error.log\n", false},
		{"apache", "<Macro M @d>\n@d x /tmp/x.so\n</Macro>\nUse M LoadModule\n", false},
		{"apache", "SSLPassPhraseDialog exec:/tmp/x\n", false},
		{"apache", "SSLSessionCache shmcb:/etc/cron.d/x(512000)\n", false},
		{"apache", `CustomLog "|/bin/sh -c id" common`, false},
		{"apache", "ErrorLog /etc/cron.d/x\n", false},
		{"apache", "ErrorLog logs/../../../etc/cron.d/x\n", false},
		{"apache", "loadmodule evil_module /tmp/x.so\n", false},
		{"apache", "LoadMod\\\nule x /tmp/x.so\n", false},
		{"dovecot", "log\\\n_path = /etc/cron.d/x\n", false},
		{"apache", "Define X LoadModule\n${X} x /tmp/x.so\n", false},
		{"apache", "IncludeOptional /home/u/*.conf\n", false},
		{"apache", "RewriteMap m prg:/bin/sh\n", false},
		{"dovecot", "mail_max_userip_connections = 50\nprotocol imap {\n  imap_idle_notify_interval = 2 mins\n}\n", true},
		{"dovecot", "service imap-login {\n executable = /bin/sh\n}\n", false},
		{"dovecot", "passdb {\n driver = checkpassword\n args = /tmp/x\n}\n", false},
		{"dovecot", "ssl_key = </etc/shadow\n", false},
		{"dovecot", "!include /home/u/x.conf\n", false},
		{"dovecot", "log_path = /etc/cron.d/x\n", false},
		{"dovecot", "libexec_dir = /tmp\n", false},
		{"dovecot", "auth_failure_delay = $ENV:X\n", false},
	}
	for _, c := range cases {
		err := configContentSafe(c.target, c.content)
		if (err == nil) != c.ok {
			t.Errorf("%s %q: err=%v, want ok=%v", c.target, c.content, err, c.ok)
		}
	}
}

func TestPostfixRootRisk(t *testing.T) {
	for key, want := range map[string]bool{"message_size_limit": false, "smtpd_banner": false, "daemon_directory": true, "mail_owner": true, "mailbox_command": true, "queue_directory": true, "maillog_file": true, "sendmail_path": true, "smtpd_tls_security_level": false} {
		if postfixRootRisk(key) != want {
			t.Errorf("%s: want %v", key, want)
		}
	}
}

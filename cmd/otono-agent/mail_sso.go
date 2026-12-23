package main

// Webmail single sign-on per mailbox. The panel asks for a one-time link; this side keeps a
// per-mailbox webmail secret in a second Dovecot passdb (/etc/dovecot/otono-sso), usable
// only from this server (allow_nets) and only until it expires, and hands it to Roundcube
// through a one-time grant file that the otono_sso plugin reads and deletes. The panel
// never sees the secret, and the mailbox password is never needed.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"otonopanel/v3/internal/security"
)

const (
	mailSSOPassdb  = "/etc/dovecot/otono-sso"
	mailSSOState   = "/var/lib/otono/mail-sso.json"
	mailSSOGrants  = "/var/lib/roundcubemail/otono-sso"
	mailSSOPlugin  = "/usr/share/roundcubemail/plugins/otono_sso"
	roundcubeConf  = "/etc/roundcubemail/config.inc.php"
	mailSSOSession = 12 * time.Hour // a webmail session re-authenticates with the secret on every request
	mailSSOLink    = 60 * time.Second
)

var (
	mailSSOMu      sync.Mutex
	mailSSOSetupMu sync.Mutex
	mailSSOTokenRE = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

// mailSSOEntry is a mailbox's current webmail secret: plain for the grant file, hashed for
// Dovecot's passdb.
type mailSSOEntry struct {
	Secret  string    `json:"secret"`
	Hash    string    `json:"hash"`
	Expires time.Time `json:"expires"`
}

// mailSSO: {email, token}. token is the panel's 64-hex one-time link token.
func mailSSO(payload map[string]any) (map[string]any, error) {
	email := strings.ToLower(str(payload, "email"))
	token := str(payload, "token")
	if !mailSSOTokenRE.MatchString(token) {
		return nil, errors.New("invalid token")
	}
	maildir := mailboxMaildir(email)
	if maildir == "" {
		return nil, errors.New("mailbox not found")
	}
	if mailDomainSuspended(email[strings.LastIndex(email, "@")+1:]) {
		return nil, errors.New("the account is suspended")
	}
	if err := mailSSOSetup(); err != nil {
		return nil, err
	}
	mailSSOMu.Lock()
	defer mailSSOMu.Unlock()
	state := mailSSOLoad()
	entry, ok := state[email]
	// A secret still valid for at least an hour is reused, so a second link does not end
	// the webmail session opened with the first.
	if !ok || time.Until(entry.Expires) < time.Hour {
		raw := make([]byte, 24)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		secret := hex.EncodeToString(raw)
		hash, err := security.SHA512Crypt(secret) // not doveadm pw -p: argv is readable in /proc
		if err != nil {
			return nil, err
		}
		entry = mailSSOEntry{Secret: secret, Hash: "{SHA512-CRYPT}" + hash, Expires: time.Now().Add(mailSSOSession)}
		state[email] = entry
	}
	if err := mailSSOWrite(state); err != nil {
		return nil, err
	}
	grant, _ := json.Marshal(map[string]any{"email": email, "password": entry.Secret, "expires": time.Now().Add(mailSSOLink).Unix()})
	// The file is named by the hash of the token: the plugin finds it from the link, and the
	// file names alone do not give a usable link.
	sum := sha256.Sum256([]byte(token))
	path := filepath.Join(mailSSOGrants, hex.EncodeToString(sum[:])+".json")
	if err := writeOwnedBy(path, grant, 0600, "apache"); err != nil {
		return nil, err
	}
	return map[string]any{"email": email, "expires": entry.Expires.Format(time.RFC3339)}, nil
}

// mailboxMaildir returns the maildir of a mailbox listed in otono-users, or "".
func mailboxMaildir(email string) string {
	if !strings.Contains(email, "@") || strings.ContainsAny(email, ":\r\n ") {
		return ""
	}
	raw, _ := os.ReadFile("/etc/dovecot/otono-users")
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Split(line, ":"); len(f) >= 6 && f[0] == email {
			return f[5]
		}
	}
	return ""
}

// mailSSOLoad reads the state file; a missing or damaged file gives an empty state.
func mailSSOLoad() map[string]mailSSOEntry {
	state := map[string]mailSSOEntry{}
	raw, err := os.ReadFile(mailSSOState)
	if err == nil {
		_ = json.Unmarshal(raw, &state)
	}
	return state
}

// mailSSOWrite drops expired and deleted mailboxes and rewrites the passdb.
func mailSSOWrite(state map[string]mailSSOEntry) error {
	var lines []string
	for email, entry := range state {
		maildir := mailboxMaildir(email)
		if time.Now().After(entry.Expires) || maildir == "" {
			delete(state, email)
			continue
		}
		// uid and gid 5000 are the virtual mail user. allow_nets: Dovecot takes this secret only
		// from clients on this server.
		lines = append(lines, email+":"+entry.Hash+":5000:5000::"+maildir+"::allow_nets=127.0.0.1/32,::1/128")
	}
	raw, _ := json.Marshal(state)
	if err := os.MkdirAll(filepath.Dir(mailSSOState), 0700); err != nil {
		return err
	}
	if err := os.WriteFile(mailSSOState, raw, 0600); err != nil {
		return err
	}
	content := strings.Join(lines, "\n")
	if content != "" {
		content += "\n"
	}
	return writeOwnedBy(mailSSOPassdb, []byte(content), 0640, "dovecot")
}

// mailSSOPrune runs from the agent's ticker: expired secrets stop working on time.
func mailSSOPrune() {
	if !fileExists(mailSSOState) {
		return
	}
	mailSSOMu.Lock()
	defer mailSSOMu.Unlock()
	_ = mailSSOWrite(mailSSOLoad())
	grants, _ := filepath.Glob(filepath.Join(mailSSOGrants, "*.json"))
	for _, g := range grants {
		if info, err := os.Lstat(g); err == nil && time.Since(info.ModTime()) > 5*time.Minute {
			_ = os.Remove(g)
		}
	}
}

// writeOwnedBy writes a file atomically: root:<owner group>, or apache:apache for apache.
// The owner and mode are set on the open file: in a folder apache owns, a path could be
// swapped for a link to any file before root's chown.
func writeOwnedBy(path string, data []byte, mode os.FileMode, owner string) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".otono-*.tmp")
	if err != nil {
		return err
	}
	uid, gid := 0, 0
	if g, err := user.LookupGroup(owner); err == nil {
		gid, _ = strconv.Atoi(g.Gid)
	}
	if owner == "apache" {
		if u, err := user.Lookup(owner); err == nil {
			uid, _ = strconv.Atoi(u.Uid)
		}
	}
	_, err = temp.Write(data)
	err = errors.Join(err, temp.Chown(uid, gid), temp.Chmod(mode), temp.Sync(), temp.Close())
	if err == nil {
		err = os.Rename(temp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(temp.Name())
	}
	return err
}

const mailSSOPluginPHP = `<?php
// Otono Panel webmail single sign-on (generated by the panel agent; edits are overwritten).
// A link ?_otono_sso=<token> names a one-time grant file written by the agent; it is read
// once, deleted, and used to log in. Without a valid grant nothing changes.
class otono_sso extends rcube_plugin
{
    private $grant = null;

    function init()
    {
        $this->add_hook('startup', [$this, 'startup']);
        $this->add_hook('authenticate', [$this, 'authenticate']);
    }

    function startup($args)
    {
        $token = isset($_GET['_otono_sso']) ? (string) $_GET['_otono_sso'] : '';
        if (!preg_match('/^[a-f0-9]{64}$/', $token)) {
            return $args;
        }
        $file = '/var/lib/roundcubemail/otono-sso/' . hash('sha256', $token) . '.json';
        $raw = @file_get_contents($file);
        @unlink($file);
        $grant = $raw === false ? null : json_decode($raw, true);
        if (!is_array($grant) || empty($grant['email']) || empty($grant['password']) || (int) ($grant['expires'] ?? 0) < time()) {
            return $args;
        }
        $rcmail = rcmail::get_instance();
        if (!empty($_SESSION['user_id'])) {
            $rcmail->kill_session(); // the link opens the mailbox it names
        }
        $this->grant = $grant;
        $args['task'] = 'login';
        $args['action'] = 'login';
        return $args;
    }

    function authenticate($args)
    {
        if ($this->grant !== null) {
            $args['user'] = $this->grant['email'];
            $args['pass'] = $this->grant['password'];
            $args['cookiecheck'] = false;
            $args['valid'] = true;
            $this->grant = null;
        }
        return $args;
    }
}
`

// mailSSOSetup installs the plugin, the grant folder and the passdb when missing.
func mailSSOSetup() error {
	mailSSOSetupMu.Lock()
	defer mailSSOSetupMu.Unlock()
	if !fileExists(roundcubeConf) {
		return errors.New("Roundcube is not installed")
	}
	// Explicit modes: the agent's umask is 0077 and Apache must read the plugin.
	if err := os.MkdirAll(mailSSOPlugin, 0755); err != nil {
		return err
	}
	_ = os.Chown(mailSSOPlugin, 0, 0)
	_ = os.Chmod(mailSSOPlugin, 0755)
	pluginFile := filepath.Join(mailSSOPlugin, "otono_sso.php")
	if current, _ := os.ReadFile(pluginFile); string(current) != mailSSOPluginPHP {
		if err := writeOwnedBy(pluginFile, []byte(mailSSOPluginPHP), 0644, "root"); err != nil {
			return err
		}
		_, _ = runFor(time.Minute, "restorecon", "-R", mailSSOPlugin)
	}
	if info, err := os.Stat(pluginFile); err == nil && info.Mode().Perm() != 0644 {
		_ = os.Chmod(pluginFile, 0644)
	}
	if err := os.MkdirAll(mailSSOGrants, 0700); err != nil {
		return err
	}
	if u, err := user.Lookup("apache"); err == nil {
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		_ = os.Chown(mailSSOGrants, uid, gid)
	}
	_ = os.Chmod(mailSSOGrants, 0700)
	_, _ = runFor(time.Minute, "restorecon", "-R", mailSSOGrants)
	// Roundcube: only the plugins line changes.
	raw, err := os.ReadFile(roundcubeConf)
	if err != nil {
		return err
	}
	text := string(raw)
	if !strings.Contains(text, "'otono_sso'") && !strings.Contains(text, `"otono_sso"`) {
		// Either quote style: Roundcube's own installer writes $config["plugins"].
		re := regexp.MustCompile(`(?m)^(\$config\[['"]plugins['"]\]\s*=\s*(?:\[|array\())`)
		if re.MatchString(text) {
			text = re.ReplaceAllString(text, "${1}'otono_sso',")
		} else {
			// No plugins line: Roundcube then loads none, so one with only ours changes nothing else.
			line := "$config['plugins'] = ['otono_sso'];\n"
			if i := strings.LastIndex(text, "?>"); i >= 0 && strings.TrimSpace(text[i+2:]) == "" {
				text = text[:i] + line + text[i:]
			} else {
				text = strings.TrimRight(text, "\n") + "\n" + line
			}
		}
		if err := writeKeepingOwner(roundcubeConf, []byte(text)); err != nil {
			return err
		}
		if out, err := runFor(time.Minute, "php", "-l", roundcubeConf); err != nil {
			_ = writeKeepingOwner(roundcubeConf, raw)
			return fmt.Errorf("Roundcube config check failed, change undone: %s", lastLines(out, 2))
		}
	}
	// Dovecot: the second passdb (the regular one fails first and Dovecot moves on).
	if !fileExists(mailSSOPassdb) {
		if err := writeOwnedBy(mailSSOPassdb, nil, 0640, "dovecot"); err != nil {
			return err
		}
	}
	conf, _ := os.ReadFile("/etc/dovecot/conf.d/99-otono.conf")
	if !strings.Contains(string(conf), mailSSOPassdb) {
		if err := mailConfigure(); err != nil {
			return err
		}
		if out, err := runFor(time.Minute, "doveadm", "reload"); err != nil {
			return fmt.Errorf("dovecot reload: %s", lastLines(out, 2))
		}
	}
	return nil
}

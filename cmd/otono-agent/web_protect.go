package main

// Password-protected directories and the IP blocker. Both are managed blocks in the
// account's own .htaccess, written through writeNoFollow (safe_paths.go).

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const privacyBegin = "# BEGIN OTONO DIRECTORY PRIVACY"
const privacyEnd = "# END OTONO DIRECTORY PRIVACY"
const ipBlockBegin = "# BEGIN OTONO IP BLOCK"
const ipBlockEnd = "# END OTONO IP BLOCK"

// directoryPrivacy enables or disables basic auth for a folder, or reports its state and users.
func directoryPrivacy(payload map[string]any) (map[string]any, error) {
	action := strings.ToLower(str(payload, "action"))
	account := str(payload, "username")
	_, abs, uid, gid, err := fileSafe(payload)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("path is not a directory")
	}
	htaccess := filepath.Join(abs, ".htaccess")
	htpasswd := filepath.Join(abs, ".htpasswd")
	switch action {
	case "enable":
		privacyUser := strings.TrimSpace(str(payload, "privacyUser"))
		password := str(payload, "password")
		if privacyUser == "" || len(password) < 8 || strings.ContainsAny(privacyUser, ":\r\n") {
			return nil, errors.New("privacy username and password of at least 8 characters are required")
		}
		if !validPrivacyUser(privacyUser) {
			return nil, errors.New("invalid privacy username")
		}
		// htpasswd follows symlinks: build the file in a root-only temp folder, never in abs.
		tempDir, err := os.MkdirTemp("", "otono-htpasswd-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(tempDir)
		tempName := filepath.Join(tempDir, "htpasswd")
		cmd := exec.Command("htpasswd", "-c", "-i", tempName, privacyUser)
		cmd.Stdin = strings.NewReader(password + "\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("htpasswd: %s", strings.TrimSpace(string(out)))
		}
		hashFile, err := readNoFollow(tempName)
		if err != nil {
			return nil, err
		}
		if err := writeNoFollow(htpasswd, hashFile, uid, gid); err != nil {
			return nil, err
		}
		block := privacyBegin + "\nAuthType Basic\nAuthName \"Otono protected directory\"\nAuthUserFile " + htaccessQuote(htpasswd) + "\nRequire valid-user\n" + privacyEnd + "\n"
		if err := upsertManagedBlock(htaccess, privacyBegin, privacyEnd, block, uid, gid); err != nil {
			return nil, err
		}
		return map[string]any{"enabled": true, "path": abs, "privacyUser": privacyUser, "account": account}, nil
	case "disable":
		if err := removeManagedBlock(htaccess, privacyBegin, privacyEnd, uid, gid); err != nil {
			return nil, err
		}
		_ = removeNoFollow(htpasswd)
		return map[string]any{"enabled": false, "path": abs}, nil
	default:
		users, disabled := []string{}, []string{}
		if raw, err := readNoFollow(htpasswd); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				if i := strings.Index(line, ":"); i > 0 {
					users = append(users, line[:i])
					if strings.HasPrefix(line[i+1:], "!") {
						disabled = append(disabled, line[:i])
					} // leech protection
				}
			}
		}
		raw, _ := readNoFollow(htaccess)
		return map[string]any{"enabled": strings.Contains(string(raw), privacyBegin), "path": abs, "users": users, "disabledUsers": disabled}, nil
	}
}

// validPrivacyUser accepts 1 to 64 printable ASCII characters without colon or space.
func validPrivacyUser(value string) bool {
	if len(value) > 64 || len(value) < 1 {
		return false
	}
	for _, ch := range value {
		if ch < 33 || ch > 126 || ch == ':' {
			return false
		}
	}
	return true
}

// ipBlocker replaces the list of blocked addresses in public_html/.htaccess.
func ipBlocker(payload map[string]any) (map[string]any, error) {
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil {
		return nil, err
	}
	username := str(payload, "username")
	if !usernameRE.MatchString(username) {
		return nil, errors.New("invalid account")
	}
	path := filepath.Join(home, "public_html", ".htaccess")
	raw, err := readNoFollow(path)
	if err != nil {
		return nil, err
	}
	kept, err := withoutManagedBlock(string(raw), ipBlockBegin, ipBlockEnd)
	if err != nil {
		return nil, err
	}
	cidrs, _ := payload["cidrs"].([]any)
	validCIDRs := []string{}
	for _, rawCIDR := range cidrs {
		cidr := strings.TrimSpace(fmt.Sprint(rawCIDR))
		if cidr == "" {
			continue
		}
		if _, err := netip.ParsePrefix(cidr); err != nil {
			if _, err2 := netip.ParseAddr(cidr); err2 != nil {
				return nil, errors.New("invalid CIDR")
			}
		}
		validCIDRs = append(validCIDRs, cidr)
	}
	uid, gid := fileOwner(username)
	if len(validCIDRs) == 0 {
		updated := strings.TrimSpace(kept)
		if updated == "" {
			_ = removeNoFollow(path)
		} else {
			if err := writeNoFollow(path, []byte(updated+"\n"), uid, gid); err != nil {
				return nil, err
			}
		}
		return map[string]any{"path": path, "count": 0}, nil
	}
	block := []string{"", ipBlockBegin, "<IfModule mod_authz_core.c>", "  <RequireAll>", "    Require all granted"}
	for _, cidr := range validCIDRs {
		block = append(block, "    Require not ip "+cidr)
	}
	block = append(block, "  </RequireAll>", "</IfModule>", ipBlockEnd, "")
	updated := strings.TrimRight(kept, "\n") + "\n" + strings.Join(block, "\n")
	if err := writeNoFollow(path, []byte(updated), uid, gid); err != nil {
		return nil, err
	}
	return map[string]any{"path": path, "count": len(validCIDRs)}, nil
}

// withoutManagedBlock drops the lines from begin to end. A begin without its end is an error:
// everything below it would be lost, the customer's own rules included.
func withoutManagedBlock(text, begin, end string) (string, error) {
	kept := []string{}
	skip := false
	for _, line := range strings.Split(text, "\n") {
		switch strings.TrimSpace(line) {
		case begin:
			skip = true
		case end:
			skip = false
		default:
			if !skip {
				kept = append(kept, line)
			}
		}
	}
	if skip {
		return "", fmt.Errorf("the line %q is missing from .htaccess: put it back below the panel's lines, or remove the line %q", end, begin)
	}
	return strings.Join(kept, "\n"), nil
}

// htaccessQuote quotes a path for Apache: a folder name may hold a space.
func htaccessQuote(path string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(path) + `"`
}

// upsertManagedBlock replaces the lines between begin and end with block, or appends block.
func upsertManagedBlock(path, begin, end, block string, uid, gid int) error {
	raw, err := readNoFollow(path)
	if err != nil {
		return err
	}
	kept, err := withoutManagedBlock(string(raw), begin, end)
	if err != nil {
		return err
	}
	updated := strings.TrimRight(kept, "\n") + "\n" + block
	return writeNoFollow(path, []byte(updated), uid, gid)
}

// removeManagedBlock drops the lines between begin and end; a file left empty is deleted.
func removeManagedBlock(path, begin, end string, uid, gid int) error {
	raw, err := readNoFollow(path)
	if err != nil {
		return err
	}
	kept, err := withoutManagedBlock(string(raw), begin, end)
	if err != nil {
		return err
	}
	updated := strings.TrimSpace(kept)
	if updated == "" {
		return removeNoFollow(path)
	}
	return writeNoFollow(path, []byte(updated+"\n"), uid, gid)
}

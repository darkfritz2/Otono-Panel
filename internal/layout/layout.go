// Package layout owns the node-local flat-file configuration layout.
//
// The control plane (otonod, unprivileged) stores inventory and sessions in
// MariaDB. The privileged agent (otono-agent, root) owns /etc/otono and the
// per-account configuration files. Nothing in the control plane writes them
// directly. This is the dual-layer boundary.
package layout

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// nameRE is an account name as the panel creates them. It cannot hold a path separator.
var nameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{2,31}$`)

// Paths are the directories the agent manages on a node.
type Paths struct {
	Etc      string
	Accounts string
	Nodes    string
	SSL      string
	Run      string
	State    string
	Logs     string
	Backups  string
	Nginx    string
	Zones    string
	PHPFPM   string
	Mail     string
}

// Default returns the standard layout. OTONO_ETC moves the configuration root.
func Default() Paths {
	etc := os.Getenv("OTONO_ETC")
	if etc == "" {
		etc = "/etc/otono"
	}
	return Paths{
		Etc:      etc,
		Accounts: filepath.Join(etc, "accounts"),
		Nodes:    filepath.Join(etc, "nodes"),
		SSL:      filepath.Join(etc, "ssl"),
		Run:      "/run/otono",
		State:    "/var/lib/otono",
		Logs:     "/var/log/otono",
		Backups:  "/var/backups/otono",
		Nginx:    "/etc/nginx/conf.d",
		Zones:    "/var/named/otono",
		PHPFPM:   "/etc/php-fpm.d",
		Mail:     "/etc/otono/mail",
	}
}

// Ensure creates the directories with their modes and gives them to root:otono, so
// the unprivileged panel can read but not write them. A failed chmod or chown is ignored.
func (p Paths) Ensure() error {
	dirs := []struct {
		path string
		mode os.FileMode
	}{
		{p.Etc, 0750}, {p.Accounts, 0750}, {p.Nodes, 0750}, {p.SSL, 0700},
		{p.Run, 0750}, {p.State, 0750}, {p.Logs, 0750}, {p.Backups, 0700},
		{p.Mail, 0750},
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir.path, dir.mode); err != nil {
			return err
		}
		_ = os.Chmod(dir.path, dir.mode)
		_ = chownOtono(dir.path)
	}
	return nil
}

// AccountDir is the configuration folder of one account. The name check keeps the
// path inside Accounts.
func (p Paths) AccountDir(username string) (string, error) {
	if !nameRE.MatchString(username) {
		return "", fmt.Errorf("invalid account name %q", username)
	}
	return filepath.Join(p.Accounts, username), nil
}

// Account is what account.conf and limits.conf record about a hosting account.
type Account struct {
	Username      string
	Domain        string
	Home          string
	Status        string
	Package       string
	FeatureListID int64
	DiskMB        int64
	BandwidthMB   int64
	PHPVersion    string
	IPAddress     string
}

// validate rejects values that could leave the account folder or break the key=value
// format. The status default is set on a copy and does not reach the caller.
func (a Account) validate() error {
	if !nameRE.MatchString(a.Username) {
		return errors.New("invalid username")
	}
	if a.Domain == "" || strings.ContainsAny(a.Domain, "/\r\n") {
		return errors.New("invalid domain")
	}
	if !strings.HasPrefix(a.Home, "/home/") && !strings.HasPrefix(a.Home, "/home2/") && !strings.HasPrefix(a.Home, "/srv/home/") {
		return errors.New("home outside managed roots")
	}
	if a.Status == "" {
		a.Status = "pending"
	}
	return nil
}

// WriteAccount writes account.conf, limits.conf and domains.conf, and creates the
// other files when they are missing. The fields the caller does not pass (CPU, memory,
// IOPS, domain count) are written with fixed values.
func (p Paths) WriteAccount(account Account) error {
	if err := account.validate(); err != nil {
		return err
	}
	dir, err := p.AccountDir(account.Username)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0750)
	_ = chownOtono(dir)
	accountFile := map[string]string{
		"username":        account.Username,
		"domain":          account.Domain,
		"home":            account.Home,
		"status":          account.Status,
		"package":         account.Package,
		"feature_list_id": strconv.FormatInt(account.FeatureListID, 10),
		"php_version":     account.PHPVersion,
		"ip_address":      account.IPAddress,
		"owner":           "otono",
		"managed_by":      "otono-agent",
	}
	if err := writeKV(filepath.Join(dir, "account.conf"), accountFile); err != nil {
		return err
	}
	limits := map[string]string{
		"disk_mb":      strconv.FormatInt(account.DiskMB, 10),
		"bandwidth_mb": strconv.FormatInt(account.BandwidthMB, 10),
		"cpu_percent":  "100",
		"memory_mb":    "0",
		"iops":         "0",
	}
	if err := writeKV(filepath.Join(dir, "limits.conf"), limits); err != nil {
		return err
	}
	domains := map[string]string{"primary": account.Domain, "count": "1"}
	if err := writeKV(filepath.Join(dir, "domains.conf"), domains); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "features.conf")); os.IsNotExist(err) {
		_ = writeKV(filepath.Join(dir, "features.conf"), map[string]string{"list_id": strconv.FormatInt(account.FeatureListID, 10)})
	}
	if _, err := os.Stat(filepath.Join(dir, "mail.conf")); os.IsNotExist(err) {
		_ = writeKV(filepath.Join(dir, "mail.conf"), map[string]string{"enabled": "0", "maildir": filepath.Join(account.Home, "mail")})
	}
	if _, err := os.Stat(filepath.Join(dir, "databases.conf")); os.IsNotExist(err) {
		_ = writeKV(filepath.Join(dir, "databases.conf"), map[string]string{"count": "0"})
	}
	_ = os.Chmod(filepath.Join(dir, "account.conf"), 0640)
	_ = os.Chmod(filepath.Join(dir, "limits.conf"), 0640)
	return nil
}

// UpdateStatus changes the status line of account.conf.
func (p Paths) UpdateStatus(username, status string) error {
	dir, err := p.AccountDir(username)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "account.conf")
	values, err := ReadKV(path)
	if err != nil {
		return err
	}
	values["status"] = status
	return writeKV(path, values)
}

// UpdateLimits rewrites the account files with a new package and limits, and keeps
// the other stored values.
func (p Paths) UpdateLimits(username string, diskMB, bandwidthMB int64, packageName string) error {
	dir, err := p.AccountDir(username)
	if err != nil {
		return err
	}
	accountValues, err := ReadKV(filepath.Join(dir, "account.conf"))
	if err != nil {
		return err
	}
	featureID, _ := strconv.ParseInt(accountValues["feature_list_id"], 10, 64)
	if err := p.WriteAccount(Account{
		Username: username, Domain: accountValues["domain"], Home: accountValues["home"],
		Status: accountValues["status"], Package: packageName, FeatureListID: featureID,
		DiskMB: diskMB, BandwidthMB: bandwidthMB, PHPVersion: accountValues["php_version"],
		IPAddress: accountValues["ip_address"],
	}); err != nil {
		return err
	}
	return nil
}

// UpdateIP changes the ip_address line of account.conf.
func (p Paths) UpdateIP(username, ip string) error {
	dir, err := p.AccountDir(username)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "account.conf")
	values, err := ReadKV(path)
	if err != nil {
		return err
	}
	values["ip_address"] = ip
	return writeKV(path, values)
}

// UpdateHome records an account's new home after it moved to another disk.
func (p Paths) UpdateHome(username, home string) error {
	if !strings.HasPrefix(home, "/home/") && !strings.HasPrefix(home, "/home2/") && !strings.HasPrefix(home, "/srv/home/") {
		return errors.New("home outside managed roots")
	}
	dir, err := p.AccountDir(username)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "account.conf")
	values, err := ReadKV(path)
	if err != nil {
		return err
	}
	values["home"] = home
	return writeKV(path, values)
}

// Rename moves an account's folder to a new user name and home. Run again after it was cut off,
// it finishes the rest.
func (p Paths) Rename(username, newName, home, newHome string) error {
	from, err := p.AccountDir(username)
	if err != nil {
		return err
	}
	to, err := p.AccountDir(newName)
	if err != nil {
		return err
	}
	if err := os.Rename(from, to); err != nil && !os.IsNotExist(err) {
		return err
	}
	files, _ := filepath.Glob(filepath.Join(to, "*.conf"))
	for _, path := range files {
		values, err := ReadKV(path)
		if err != nil {
			return err
		}
		for key, value := range values {
			if value == home || strings.HasPrefix(value, home+"/") {
				values[key] = newHome + strings.TrimPrefix(value, home)
			}
		}
		if _, ok := values["username"]; ok {
			values["username"] = newName
		}
		if err := writeKV(path, values); err != nil {
			return err
		}
	}
	return nil
}

// UpdateDomain records an account's new main domain.
func (p Paths) UpdateDomain(username, domain string) error {
	dir, err := p.AccountDir(username)
	if err != nil {
		return err
	}
	for file, key := range map[string]string{"account.conf": "domain", "domains.conf": "primary"} {
		values, err := ReadKV(filepath.Join(dir, file))
		if err != nil {
			return err
		}
		values[key] = domain
		if err := writeKV(filepath.Join(dir, file), values); err != nil {
			return err
		}
	}
	return nil
}

// WriteDomain writes the site-<domain>.conf file of one site.
func (p Paths) WriteDomain(username, domain, documentRoot, phpVersion, engine string) error {
	dir, err := p.AccountDir(username)
	if err != nil {
		return err
	}
	values := map[string]string{
		"domain":        domain,
		"document_root": documentRoot,
		"php_version":   phpVersion,
		"engine":        engine,
	}
	return writeKV(filepath.Join(dir, "site-"+safeName(domain)+".conf"), values)
}

// RemoveDomain removes the site-<domain>.conf file of a site that left the account.
func (p Paths) RemoveDomain(username, domain string) error {
	dir, err := p.AccountDir(username)
	if err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, "site-"+safeName(domain)+".conf")); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// RemoveAccount removes the folder of an account that was terminated.
func (p Paths) RemoveAccount(username string) error {
	dir, err := p.AccountDir(username)
	if err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

// WriteNode writes the nodes/<name>.conf file of one node.
func (p Paths) WriteNode(name, role, endpoint string) error {
	if name == "" || strings.ContainsAny(name, "/\r\n") {
		return errors.New("invalid node name")
	}
	values := map[string]string{"name": name, "role": role, "endpoint": endpoint, "agent": "otono-agent-v3"}
	return writeKV(filepath.Join(p.Nodes, safeName(name)+".conf"), values)
}

// safeName makes a value safe as a file name: lower case, and every character outside
// a-z, 0-9, dot, dash and underscore becomes an underscore.
func safeName(value string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, strings.ToLower(value))
}

// writeKV writes a key=value file through a temporary file and a rename, so a reader
// never sees half a file. Line breaks in values become spaces, so a value cannot add a key.
func writeKV(path string, values map[string]string) error {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var builder strings.Builder
	builder.WriteString("# Otono Panel v3 - generated by otono-agent; do not edit by hand\n")
	for _, key := range keys {
		builder.WriteString(key)
		builder.WriteString("=")
		builder.WriteString(strings.ReplaceAll(strings.ReplaceAll(values[key], "\n", " "), "\r", " "))
		builder.WriteString("\n")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	temp, err := os.CreateTemp(filepath.Dir(path), ".otono-*.tmp")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if err := temp.Chmod(0640); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.WriteString(builder.String()); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	_ = chownOtono(tempName)
	return os.Rename(tempName, path)
}

// ReadKV reads a key=value file. Comment lines and lines without "=" are skipped.
func ReadKV(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		values[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	return values, nil
}

// chownOtono sets the owner to root and the group to otono.
func chownOtono(path string) error {
	group, err := user.LookupGroup("otono")
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return err
	}
	return os.Chown(path, 0, gid)
}

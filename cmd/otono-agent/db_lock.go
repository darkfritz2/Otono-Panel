// The database users of a suspended account (docs/DATABASES.md). They are logins of their own: with a
// password out of a site's settings somebody could still open the databases in phpMyAdmin's login form.
//
// What was locked here is on disk until the unsuspend. A user that was locked before stays locked then.

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
)

var (
	dbLockDir       = "/var/lib/otono/db-lock" // a test changes it
	dbLockMu        sync.Mutex
	dbLockAccountRE = regexp.MustCompile(`^a[0-9]{1,12}$`)
)

// lockedDBUser is one user@host on one server (0: the local one).
type lockedDBUser struct {
	Server     int
	User, Host string
}

type dbLockState struct {
	Users []lockedDBUser // MariaDB
	Roles []string       // PostgreSQL
}

func (st dbLockState) save(path string) error {
	if len(st.Users)+len(st.Roles) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	raw, _ := json.Marshal(st)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return writeFileAtomic(path, raw, 0600)
}

// databaseLock is the op account.dblock: {account: "a<panel id>", action, users, roles, hosts}. The panel's id
// and not the user name, which a rename changes between the two. Action lock closes the named MariaDB
// users and PostgreSQL roles and ends their connections, unlock opens what lock closed, and forget
// drops the record of a terminated account. All may be repeated.
func databaseLock(payload map[string]any) (map[string]any, error) {
	account := str(payload, "account")
	if !dbLockAccountRE.MatchString(account) {
		return nil, errors.New("invalid account")
	}
	dbLockMu.Lock()
	defer dbLockMu.Unlock()
	path := filepath.Join(dbLockDir, account+".json")
	var st dbLockState
	raw, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(raw, &st)
	}
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("list of locked database users: %w", err)
	}
	switch str(payload, "action") {
	case "lock":
		err = st.lock(path, stringList(payload["users"]), stringList(payload["roles"]), stringList(payload["hosts"]))
	case "unlock":
		err = st.unlock(path)
	case "forget":
		err = dbLockState{}.save(path)
	default:
		return nil, errors.New("invalid action")
	}
	return map[string]any{"users": len(st.Users), "roles": len(st.Roles)}, err
}

// lock goes on after a failure: a server that does not answer must not leave the others open.
func (st *dbLockState) lock(path string, users, roles, hosts []string) error {
	var failed []error
	for _, user := range users {
		if !databaseIdent(user) || systemDBUsers[user] || user == "roundcube" { // the webmail's own
			failed = append(failed, errors.New("invalid database user"))
			continue
		}
		servers, err := userServers(user)
		if err != nil {
			failed = append(failed, err)
			continue
		}
		for _, s := range servers {
			if err := st.lockOn(path, s, user, hosts); err != nil {
				failed = append(failed, err)
			}
		}
	}
	for _, role := range roles {
		if !pgName(role) || role == "postgres" {
			failed = append(failed, errors.New("invalid database role"))
			continue
		}
		open, err := pgAdmin(fmt.Sprintf("SELECT 1 FROM pg_roles WHERE rolcanlogin AND rolname='%s';", role))
		if err != nil {
			failed = append(failed, fmt.Errorf("postgresql: %s", pgMessage(open)))
			continue
		}
		if open == "1" && !slices.Contains(st.Roles, role) {
			st.Roles = append(st.Roles, role)
			if err := st.save(path); err != nil {
				return err
			}
		}
		if err := pgRun(fmt.Sprintf("ALTER ROLE \"%s\" NOLOGIN;\nSELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename='%[1]s';", role)); err != nil && open == "1" {
			failed = append(failed, err)
		}
	}
	return errors.Join(failed...)
}

// lockOn locks the user for every host here. On another server only for the hosts the panel gave it:
// this server and the remote hosts of the account's databases. The name at another host there is
// somebody else's.
func (st *dbLockState) lockOn(path string, s *dbServer, user string, hosts []string) error {
	out, err := s.scriptSoon(fmt.Sprintf("SELECT Host,COALESCE(JSON_VALUE(Priv,'$.account_locked'),0) FROM mysql.global_priv WHERE User='%s';", user))
	if err != nil {
		return err
	}
	for i := range hosts {
		hosts[i] = strings.ToLower(strings.TrimSpace(hosts[i])) // as MariaDB stores them
	}
	var failed []error
	for _, row := range strings.Split(out, "\n") {
		host, locked, _ := strings.Cut(row, "\t")
		if row == "" || s != nil && host != s.userHost() && !slices.Contains(hosts, host) {
			continue
		}
		if !databaseHost(host) {
			failed = append(failed, fmt.Errorf("%s stays open for a host of an unexpected form", user))
			continue
		}
		if locked == "1" {
			continue
		}
		// Recorded first: a crash in between must not leave a user locked that nobody opens again.
		entry := lockedDBUser{s.id(), user, host}
		if !slices.Contains(st.Users, entry) {
			st.Users = append(st.Users, entry)
			if err := st.save(path); err != nil {
				return errors.Join(append(failed, err)...)
			}
		}
		if _, err := s.scriptSoon(fmt.Sprintf("ALTER USER '%s'@'%s' ACCOUNT LOCK;", user, host)); err != nil {
			failed = append(failed, err)
		}
	}
	// A lock refuses new sign-ins only. Here without a host: KILL compares it with the client's real
	// address, so a user's '10.0.0.%' would end nothing.
	// shortcut: on another server a connection from a host given as a pattern ends on its own only;
	// match the process list against the pattern when that is too late.
	kill := fmt.Sprintf("KILL USER '%s';", user)
	if s != nil {
		kill = fmt.Sprintf("KILL USER '%s'@'%s';", user, s.userHost())
		for _, host := range hosts {
			if databaseHost(host) && !strings.ContainsAny(host, "%_") && host != s.userHost() {
				kill += fmt.Sprintf(" KILL USER '%s'@'%s';", user, host)
			}
		}
	}
	if _, err := s.scriptSoon(kill); err != nil {
		failed = append(failed, fmt.Errorf("the open connections of %s stay: %w", user, err))
	}
	return errors.Join(failed...)
}

// unlock keeps in the record what could not be opened, for the next try.
func (st *dbLockState) unlock(path string) error {
	var failed []error
	reg, err := readDBRegistry()
	if err != nil {
		return err
	}
	st.Users = slices.DeleteFunc(st.Users, func(u lockedDBUser) bool {
		known := u.Server == 0 || slices.ContainsFunc(reg.Servers, func(s dbServer) bool { return s.ID == u.Server })
		if !known {
			log.Printf("account.dblock: the database server %d of %s is gone", u.Server, u.User)
			return true
		}
		s, err := reg.server(u.Server)
		if err == nil {
			_, err = s.scriptSoon(fmt.Sprintf("ALTER USER IF EXISTS '%s'@'%s' ACCOUNT UNLOCK;", u.User, u.Host))
		}
		if err != nil {
			failed = append(failed, err)
		}
		return err == nil
	})
	st.Roles = slices.DeleteFunc(st.Roles, func(role string) bool {
		there, err := pgAdmin(fmt.Sprintf("SELECT 1 FROM pg_roles WHERE rolname='%s';", role))
		if err != nil {
			err = fmt.Errorf("postgresql: %s", pgMessage(there))
		} else if strings.TrimSpace(there) == "1" { // dropped meanwhile: nothing to open
			err = pgRun(fmt.Sprintf("ALTER ROLE \"%s\" LOGIN;", role))
		}
		if err != nil {
			failed = append(failed, err)
		}
		return err == nil
	})
	return errors.Join(append(failed, st.save(path))...)
}

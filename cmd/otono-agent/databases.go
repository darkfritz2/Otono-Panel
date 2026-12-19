// MariaDB databases and their users.

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// databaseIdent accepts a database or user name: a-z first, then a-z, 0-9 or _, 3 to 64 long.
func databaseIdent(value string) bool {
	if len(value) < 3 || len(value) > 64 || !(value[0] >= 'a' && value[0] <= 'z') {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '_' {
			return false
		}
	}
	return true
}

// databaseRemoteHosts returns the valid entries of payload remoteHosts; others are dropped.
func databaseRemoteHosts(payload map[string]any) []string {
	hosts := []string{}
	raw, _ := payload["remoteHosts"].([]any)
	for _, value := range raw {
		host := strings.TrimSpace(fmt.Sprint(value))
		if databaseHost(host) {
			hosts = append(hosts, host)
		}
	}
	return hosts
}

// databaseHost accepts a MySQL host pattern. It has no quote characters, so it is safe in '...'.
func databaseHost(value string) bool {
	if value == "%" {
		return true
	}
	if len(value) < 1 || len(value) > 255 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '.' && r != '-' && r != '_' && r != ':' && r != '%' {
			return false
		}
	}
	return true
}

// databaseCreate makes a database and its user. Names and password are checked first,
// because they are put into the SQL text.
func databaseCreate(payload map[string]any) (map[string]any, error) {
	name := str(payload, "name")
	username := str(payload, "username")
	password := str(payload, "password")
	engine := str(payload, "engine")
	if engine == "" {
		engine = "mariadb"
	}
	charset := str(payload, "charset")
	if charset == "" {
		charset = "utf8mb4"
	}
	if !databaseIdent(name) || !databaseIdent(username) {
		return nil, errors.New("invalid database or username")
	}
	// Never a system or panel schema, never a system login: the statements below give every
	// right on the database and set the user's password.
	if !detectDBAllowed(name) || systemDBUsers[username] {
		return nil, errors.New("reserved database or username")
	}
	if len(password) < 12 || strings.ContainsAny(password, "\r\n'\\") {
		return nil, errors.New("invalid database password")
	}
	if charset != "utf8mb4" && charset != "utf8" && charset != "latin1" {
		return nil, errors.New("unsupported charset")
	}
	if engine == "postgres" || engine == "postgresql" {
		if !pgNewName(name) || !pgNewName(username) {
			return nil, errors.New("invalid database or username")
		}
		if err := pgRun(fmt.Sprintf("BEGIN;\nCREATE ROLE \"%s\" LOGIN PASSWORD '%s';\n%s\nCOMMIT;", username, password, pgMarkUser(username))); err != nil {
			return nil, err
		}
		if err := pgRun(fmt.Sprintf(`CREATE DATABASE "%s" OWNER "%s";`, name, username)); err != nil {
			_ = pgRun(fmt.Sprintf(`DROP ROLE "%s";`, username)) // made just above; databaseDelete drops only the owner of a database
			return nil, err
		}
		// Otherwise every role may connect, the query page's account roles too (postgres_query.go).
		if err := pgRun(fmt.Sprintf(`REVOKE CONNECT ON DATABASE "%s" FROM PUBLIC;`, name)); err != nil {
			return nil, err
		}
		return map[string]any{"name": name, "username": username, "engine": "postgres", "created": true}, nil
	}
	reg, err := readDBRegistry()
	if err != nil {
		return nil, err
	}
	s, err := reg.server(intValue(payload, "serverId", reg.Default))
	if err != nil {
		return nil, err
	}
	if err := claimDatabase(s, name, username); err != nil {
		return nil, err
	}
	hosts := append([]string{s.userHost()}, databaseRemoteHosts(payload)...)
	var statements []string
	statements = append(statements, fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET %s COLLATE %s_unicode_ci;", name, charset, charset))
	for _, host := range hosts {
		statements = append(statements,
			fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'%s' IDENTIFIED BY '%s';", username, host, password),
			// One that was left over must not open the new database with its old password.
			fmt.Sprintf("ALTER USER '%s'@'%s' IDENTIFIED BY '%s';", username, host, password),
			fmt.Sprintf("GRANT ALL PRIVILEGES ON %s TO '%s'@'%s';", grantDB(name), username, host))
	}
	statements = append(statements, "FLUSH PRIVILEGES;")
	if _, err := s.script("", strings.Join(statements, "\n")); err != nil {
		return nil, err
	}
	return map[string]any{"name": name, "username": username, "engine": "mariadb", "charset": charset, "remoteHosts": hosts, "created": true}, nil
}

// databaseDelete drops a database and its user.
func databaseDelete(payload map[string]any) (map[string]any, error) {
	name := str(payload, "name")
	username := str(payload, "username")
	engine := str(payload, "engine")
	if !detectDBAllowed(name) || !databaseIdent(username) {
		return nil, errors.New("invalid database or username")
	}
	if engine == "postgres" || engine == "postgresql" {
		if !pgName(name) || !pgName(username) { // databaseCreate refused it: nothing is there
			return map[string]any{"name": name, "engine": "postgres", "deleted": true}, nil
		}
		there, err := pgOwnedBy(name, username)
		if err != nil {
			return nil, err
		}
		if there {
			// Marked first (older ones are not), so that a next try finds it when only half of this works.
			if err := pgRun(fmt.Sprintf("%s\nDROP DATABASE \"%s\";\nDROP ROLE \"%s\";", pgMarkUser(username), name, username)); err != nil {
				return nil, err
			}
		} else if err := pgDropLeftUser(username); err != nil {
			// Any other role of this name is somebody else's, and why the database was never made.
			return nil, err
		}
		return map[string]any{"name": name, "engine": "postgres", "deleted": true}, nil
	}
	s, err := serverOf(name)
	if err != nil {
		return nil, err
	}
	hosts := append([]string{s.userHost()}, databaseRemoteHosts(payload)...)
	var statements []string
	// A user with grants on other databases too (a cPanel import, migration_cpanel.go) stays
	// for them; its grants here go with the database. mysql.db keeps "_" escaped as "\_".
	escaped := strings.ReplaceAll(name, "_", `\\_`)
	servers, err := userServers(username)
	if err != nil {
		return nil, err
	}
	shared, kept := false, false // still needed on this server, and on any
	for _, at := range servers {
		others, err := at.count(fmt.Sprintf("SELECT COUNT(*) FROM mysql.db WHERE User='%s' AND Db NOT IN ('%s','%s');", username, name, escaped))
		if err != nil {
			return nil, err
		}
		shared = shared || others > 0 && at.id() == s.id()
		kept = kept || others > 0
	}
	if ours, err := dbUserRecorded(s, username); err != nil {
		return nil, err
	} else if !ours {
		shared = true // somebody else's user of this name on that server: it stays
	}
	for _, host := range hosts {
		if !shared {
			statements = append(statements, fmt.Sprintf("DROP USER IF EXISTS '%s'@'%s';", username, host))
		}
	}
	// MariaDB keeps the rights of the other users on a dropped database: a later one of the same
	// name would open to them.
	if grants, err := s.grants([]string{name}); err == nil && grantsSafe(grants) == nil {
		for _, g := range grants {
			if shared || g.user != username {
				statements = append(statements, revokeSQL(g))
			}
		}
	}
	statements = append(statements, fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;", name), "FLUSH PRIVILEGES;")
	if _, err := s.script("", strings.Join(statements, "\n")); err != nil {
		return nil, err
	}
	if !shared {
		if err := rememberDBUser(s, username, false); err != nil {
			return nil, err
		}
	}
	if err := forgetDatabase(name); err != nil {
		return nil, err
	}
	result := map[string]any{"name": name, "engine": "mariadb", "deleted": true}
	if kept {
		result["userKept"] = username // the panel lists it as a further user from now on
	}
	return result, nil
}

// databasePassword sets a new password for a database user on every host it has.
func databasePassword(payload map[string]any) (map[string]any, error) {
	name := str(payload, "name")
	username := str(payload, "username")
	password := str(payload, "password")
	engine := str(payload, "engine")
	if !databaseIdent(name) || !databaseIdent(username) || len(password) < 12 || strings.ContainsAny(password, "\r\n'\\") {
		return nil, errors.New("invalid database password request")
	}
	if engine == "postgres" || engine == "postgresql" {
		there, err := pgOwnedBy(name, username)
		if err != nil {
			return nil, err
		}
		if !there {
			return nil, errors.New("the database does not exist")
		}
		if err := pgRun(fmt.Sprintf(`ALTER ROLE "%s" WITH PASSWORD '%s';`, username, password)); err != nil {
			return nil, err
		}
		return map[string]any{"passwordChanged": true}, nil
	}
	// On every server and for every host it has: the customer has one user with one password.
	if err := setDBUserPassword(username, password); err != nil {
		return nil, err
	}
	return map[string]any{"passwordChanged": true}, nil
}

// databaseRemote replaces the remote hosts a MariaDB user may connect from: the old
// non-local entries are dropped and the new list is created.
func databaseRemote(payload map[string]any) (map[string]any, error) {
	name := str(payload, "name")
	username := str(payload, "username")
	password := str(payload, "password")
	engine := str(payload, "engine")
	if engine == "postgres" || engine == "postgresql" {
		return nil, errors.New("PostgreSQL remote access requires pg_hba configuration")
	}
	if !databaseIdent(name) || !databaseIdent(username) || len(password) < 12 || strings.ContainsAny(password, "\r\n'\\") {
		return nil, errors.New("invalid database request")
	}
	hosts := databaseRemoteHosts(payload)
	s, err := serverOf(name)
	if err != nil {
		return nil, err
	}
	// The new hosts get the rights the user has here, on every database: they may be fewer than all.
	var names []string
	rows, err := s.query("mysql", fmt.Sprintf("SELECT DISTINCT REPLACE(Db,'\\\\','') FROM mysql.db WHERE User='%s' AND Host='%s';", username, s.userHost()))
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if databaseIdent(r[0]) {
			names = append(names, r[0])
		}
	}
	grants, err := s.grants(names)
	if err != nil {
		return nil, err
	}
	var statements []string
	old, err := s.userHosts(username)
	if err != nil {
		return nil, err
	}
	for _, host := range old {
		if host != s.userHost() {
			statements = append(statements, fmt.Sprintf("DROP USER IF EXISTS '%s'@'%s';", username, host))
		}
	}
	for _, host := range append([]string{s.userHost()}, hosts...) {
		statements = append(statements, fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'%s' IDENTIFIED BY '%s';", username, host, password))
		for _, g := range grants {
			if g.user != username || g.host != s.userHost() || host == s.userHost() {
				continue
			}
			list, err := privilegeList(g.privileges)
			if err != nil {
				return nil, err
			}
			statements = append(statements, fmt.Sprintf("GRANT %s ON %s TO '%s'@'%s';", list, grantDB(strings.ReplaceAll(g.pattern, `\`, "")), username, host))
		}
	}
	statements = append(statements, "FLUSH PRIVILEGES;")
	if _, err := s.script("", strings.Join(statements, "\n")); err != nil {
		return nil, err
	}
	return map[string]any{"remoteHosts": hosts}, nil
}

// databaseRemoteService makes MariaDB listen on all addresses (or loopback only) and sets the firewall.
func databaseRemoteService(payload map[string]any) (map[string]any, error) {
	enabled, _ := payload["enabled"].(bool)
	configPath := "/etc/my.cnf.d/otono-remote.cnf"
	if enabled {
		if err := os.WriteFile(configPath, []byte("[mysqld]\nbind-address = 0.0.0.0\n"), 0644); err != nil {
			return nil, err
		}
		_ = os.Chmod(configPath, 0644)
		_ = firewallOpen("3306/tcp", true)
	} else {
		if err := os.WriteFile(configPath, []byte("[mysqld]\nbind-address = 127.0.0.1\n"), 0644); err != nil {
			return nil, err
		}
		_ = os.Chmod(configPath, 0644)
		_ = firewallOpen("3306/tcp", false)
	}
	if out, err := exec.Command("systemctl", "restart", "mariadb").CombinedOutput(); err != nil {
		return nil, fmt.Errorf("mariadb restart: %s", strings.TrimSpace(string(out)))
	}
	return map[string]any{"enabled": enabled}, nil
}

// databaseStats returns the size in MB of each named database, and the servers that do not answer.
func databaseStats(payload map[string]any) (map[string]any, error) {
	raw, _ := json.Marshal(payload["databases"])
	var databases []map[string]any
	if err := json.Unmarshal(raw, &databases); err != nil {
		return nil, err
	}
	sizes := map[string]float64{}
	var mysqlNames []string
	for _, db := range databases {
		name := fmt.Sprint(db["name"])
		engine := fmt.Sprint(db["engine"])
		if !databaseIdent(name) {
			continue
		}
		if engine == "postgres" || engine == "postgresql" {
			if out, err := pgAdmin(fmt.Sprintf("SELECT pg_database_size('%s');", name)); err == nil {
				var bytes int64
				fmt.Sscan(out, &bytes)
				sizes[name] = float64(bytes) / 1024 / 1024
			}
		} else {
			mysqlNames = append(mysqlNames, name)
		}
	}
	groups, err := groupByServer(mysqlNames)
	if err != nil {
		return nil, err
	}
	problems := []string{}
	for _, g := range groups {
		rows, err := g.server.query("", "SELECT table_schema, ROUND(SUM(data_length+index_length)/1024/1024,2) FROM information_schema.tables WHERE table_schema IN ("+g.list()+") GROUP BY table_schema;")
		if err != nil {
			problems = append(problems, err.Error())
		}
		for _, r := range rows {
			var size float64
			fmt.Sscan(r[1], &size)
			sizes[r[0]] = size
		}
	}
	return map[string]any{"sizes": sizes, "problems": problems}, nil
}

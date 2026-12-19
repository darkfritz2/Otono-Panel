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
	if len(password) < 12 || strings.ContainsAny(password, "\r\n'\\") {
		return nil, errors.New("invalid database password")
	}
	if charset != "utf8mb4" && charset != "utf8" && charset != "latin1" {
		return nil, errors.New("unsupported charset")
	}
	hosts := append([]string{"localhost"}, databaseRemoteHosts(payload)...)
	if engine == "postgres" || engine == "postgresql" {
		for _, statement := range []string{
			fmt.Sprintf("CREATE ROLE \"%s\" LOGIN PASSWORD '%s'", username, password),
			fmt.Sprintf("CREATE DATABASE \"%s\" OWNER \"%s\"", name, username),
		} {
			if out, err := exec.Command("runuser", "-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1", "-c", statement).CombinedOutput(); err != nil {
				return nil, fmt.Errorf("postgresql: %s", strings.TrimSpace(string(out)))
			}
		}
		return map[string]any{"name": name, "username": username, "engine": "postgres", "created": true}, nil
	}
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
	if out, err := exec.Command("mysql", "-uroot", "-e", strings.Join(statements, " ")).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("mysql: %s", strings.TrimSpace(string(out)))
	}
	return map[string]any{"name": name, "username": username, "engine": "mariadb", "charset": charset, "remoteHosts": hosts, "created": true}, nil
}

// databaseDelete drops a database and its user.
func databaseDelete(payload map[string]any) (map[string]any, error) {
	name := str(payload, "name")
	username := str(payload, "username")
	engine := str(payload, "engine")
	if !databaseIdent(name) || !databaseIdent(username) {
		return nil, errors.New("invalid database or username")
	}
	if engine == "postgres" || engine == "postgresql" {
		for _, statement := range []string{
			fmt.Sprintf("DROP DATABASE IF EXISTS \"%s\"", name),
			fmt.Sprintf("DROP ROLE IF EXISTS \"%s\"", username),
		} {
			if out, err := exec.Command("runuser", "-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1", "-c", statement).CombinedOutput(); err != nil {
				return nil, fmt.Errorf("postgresql: %s", strings.TrimSpace(string(out)))
			}
		}
		return map[string]any{"name": name, "engine": "postgres", "deleted": true}, nil
	}
	hosts := append([]string{"localhost"}, databaseRemoteHosts(payload)...)
	var statements []string
	// A user with grants on other databases too (a cPanel import, migration_cpanel.go) stays
	// for them; its grants here go with the database. mysql.db keeps "_" escaped as "\_".
	escaped := strings.ReplaceAll(name, "_", `\\_`)
	others, err := exec.Command("mysql", "-uroot", "-N", "-e", fmt.Sprintf("SELECT COUNT(*) FROM mysql.db WHERE User='%s' AND Db NOT IN ('%s','%s')", username, name, escaped)).Output()
	shared := err == nil && strings.TrimSpace(string(others)) != "0"
	for _, host := range hosts {
		if !shared {
			statements = append(statements, fmt.Sprintf("DROP USER IF EXISTS '%s'@'%s';", username, host))
		}
	}
	// MariaDB keeps the rights of the other users on a dropped database: a later one of the same
	// name would open to them.
	if grants, err := dbGrants([]string{name}); err == nil && grantsSafe(grants) == nil {
		for _, g := range grants {
			if shared || g.user != username {
				statements = append(statements, revokeSQL(g))
			}
		}
	}
	statements = append(statements, fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;", name), "FLUSH PRIVILEGES;")
	if out, err := exec.Command("mysql", "-uroot", "-e", strings.Join(statements, " ")).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("mysql: %s", strings.TrimSpace(string(out)))
	}
	result := map[string]any{"name": name, "engine": "mariadb", "deleted": true}
	if shared {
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
		sql := fmt.Sprintf("ALTER ROLE \"%s\" WITH PASSWORD '%s';", username, password)
		if out, err := exec.Command("runuser", "-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1", "-c", sql).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("postgresql: %s", strings.TrimSpace(string(out)))
		}
		return map[string]any{"passwordChanged": true}, nil
	}
	hosts := append([]string{"localhost"}, databaseRemoteHosts(payload)...)
	var statements []string
	for _, host := range hosts {
		statements = append(statements, fmt.Sprintf("ALTER USER '%s'@'%s' IDENTIFIED BY '%s';", username, host, password))
	}
	statements = append(statements, "FLUSH PRIVILEGES;")
	if out, err := exec.Command("mysql", "-uroot", "-e", strings.Join(statements, " ")).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("mysql: %s", strings.TrimSpace(string(out)))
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
	// The new hosts get the rights the user has here, on every database: they may be fewer than all.
	var names []string
	rows, err := dbQuery("mysql", fmt.Sprintf("SELECT DISTINCT REPLACE(Db,'\\\\','') FROM mysql.db WHERE User='%s' AND Host='localhost';", username))
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if databaseIdent(r[0]) {
			names = append(names, r[0])
		}
	}
	grants, err := dbGrants(names)
	if err != nil {
		return nil, err
	}
	var statements []string
	if out, err := exec.Command("mysql", "-uroot", "-N", "-e", fmt.Sprintf("SELECT Host FROM mysql.user WHERE User='%s' AND Host<>'localhost'", username)).CombinedOutput(); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			host := strings.TrimSpace(line)
			if host != "" {
				statements = append(statements, fmt.Sprintf("DROP USER IF EXISTS '%s'@'%s';", username, host))
			}
		}
	}
	for _, host := range append([]string{"localhost"}, hosts...) {
		statements = append(statements, fmt.Sprintf("CREATE USER IF NOT EXISTS '%s'@'%s' IDENTIFIED BY '%s';", username, host, password))
		for _, g := range grants {
			if g.user != username || g.host != "localhost" || host == "localhost" {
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
	if out, err := exec.Command("mysql", "-uroot", "-e", strings.Join(statements, " ")).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("mysql: %s", strings.TrimSpace(string(out)))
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

// databaseStats returns the size in MB of each named database.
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
			if out, err := exec.Command("runuser", "-u", "postgres", "--", "psql", "-tAc", fmt.Sprintf("SELECT pg_database_size('%s')", name)).Output(); err == nil {
				var bytes int64
				fmt.Sscan(strings.TrimSpace(string(out)), &bytes)
				sizes[name] = float64(bytes) / 1024 / 1024
			}
		} else {
			mysqlNames = append(mysqlNames, "'"+name+"'")
		}
	}
	if len(mysqlNames) > 0 {
		query := fmt.Sprintf("SELECT table_schema, ROUND(SUM(data_length+index_length)/1024/1024,2) FROM information_schema.tables WHERE table_schema IN (%s) GROUP BY table_schema", strings.Join(mysqlNames, ","))
		if out, err := exec.Command("mysql", "-uroot", "-N", "-e", query).Output(); err == nil {
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				parts := strings.SplitN(line, "\t", 2)
				if len(parts) != 2 {
					continue
				}
				var size float64
				fmt.Sscan(parts[1], &size)
				sizes[parts[0]] = size
			}
		}
	}
	return map[string]any{"sizes": sizes}, nil
}

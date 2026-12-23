// Database servers besides the panel's own: the agents get the list, and say which database is where.

package worker

import (
	"errors"
	"fmt"
	"log"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// databaseJobs make, drop or rename databases: the list of their servers is read again afterwards.
var databaseJobs = map[string]bool{
	"account.terminate": true, "backup.restore": true, "catalog.install": true, "database.create": true, "database.delete": true,
	"database.rename": true, "migration.restore": true, "wordpress.install": true, "wordpress.staging": true,
}

// DatabaseServerSecret binds a sealed password to its server. Negative, so that it never opens as
// the secret of the panel user with the same number, which the same key seals.
func DatabaseServerSecret(id int64) int64 { return -id }

// DatabaseServerPayload is one server as the agent takes it, with the password opened.
func DatabaseServerPayload(st *store.Store, id int64) (map[string]any, error) {
	var name, host, user, sealed, ca string
	var port int
	var tls bool
	if err := st.DB.QueryRow("SELECT name,host,port,username,password,tls,ca FROM database_servers WHERE id=?", id).Scan(&name, &host, &port, &user, &sealed, &tls, &ca); err != nil {
		return nil, err
	}
	password, err := security.OpenTOTP(DatabaseServerSecret(id), sealed)
	if err != nil {
		return nil, fmt.Errorf("password of the database server %s: %w", name, err)
	}
	return map[string]any{"id": id, "name": name, "host": host, "port": port, "user": user, "password": password, "tls": tls, "ca": ca}, nil
}

// SyncDatabaseServers sends every agent the list of database servers and takes over where its
// databases are. The answer says, by server id, which servers the panel's own agent cannot reach.
func SyncDatabaseServers(st *store.Store, ag agent.Client) (map[string]string, error) {
	ids, def := []int64{}, int64(0)
	rows, err := st.DB.Query("SELECT id,is_default FROM database_servers ORDER BY id")
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var id int64
		var isDefault bool
		if err := rows.Scan(&id, &isDefault); err != nil {
			rows.Close()
			return nil, err
		}
		if ids = append(ids, id); isDefault {
			def = id
		}
	}
	rows.Close()
	servers := []any{}
	for _, id := range ids {
		s, err := DatabaseServerPayload(st, id)
		if err != nil {
			return nil, err
		}
		servers = append(servers, s)
	}
	type node struct {
		id       int64
		endpoint string
		local    bool
	}
	nodes := []node{}
	if rows, err = st.DB.Query("SELECT id,endpoint,is_local FROM nodes WHERE status<>'joining' AND role<>'dns' ORDER BY id"); err != nil {
		return nil, err
	}
	for rows.Next() {
		var n node
		if err := rows.Scan(&n.id, &n.endpoint, &n.local); err != nil {
			rows.Close()
			return nil, err
		}
		nodes = append(nodes, n)
	}
	rows.Close()
	problems := map[string]string{}
	for _, n := range nodes {
		// Only databases that still exist in the panel, and only those of this node's accounts.
		const here = `SELECT x.name FROM (SELECT name,account_id FROM account_databases UNION ALL SELECT db_name,account_id FROM app_services WHERE db_name<>'') x
			JOIN accounts a ON a.id=x.account_id WHERE a.node_id=?`
		known := map[string]any{}
		rows, err := st.DB.Query("SELECT name,server_id FROM database_locations WHERE name IN ("+here+")", n.id)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var name string
			var id int64
			if err := rows.Scan(&name, &id); err != nil {
				rows.Close()
				return nil, err
			}
			known[name] = id
		}
		rows.Close()
		result, err := ag.Call(n.endpoint, "dbserver.sync", map[string]any{"servers": servers, "default": def, "databases": known})
		if err != nil {
			if n.local {
				return nil, err
			}
			log.Printf("database servers: node %d: %v", n.id, err)
			continue
		}
		now, ok := result["databases"].(map[string]any)
		if !ok {
			return nil, errors.New("the agent did not say where the databases are")
		}
		for name := range known {
			if _, still := now[name]; !still {
				if _, err := st.DB.Exec("DELETE FROM database_locations WHERE name=?", name); err != nil {
					return nil, err
				}
			}
		}
		for name, id := range now {
			if _, err := st.DB.Exec("INSERT INTO database_locations(name,server_id) VALUES (?,?) ON DUPLICATE KEY UPDATE server_id=VALUES(server_id)", name, id); err != nil {
				return nil, err
			}
		}
		if errs, _ := result["errors"].(map[string]any); n.local {
			for id, text := range errs {
				problems[id] = fmt.Sprint(text)
			}
		}
	}
	// Names of databases that are gone; a server with none left can be removed.
	_, err = st.DB.Exec("DELETE FROM database_locations WHERE name NOT IN (SELECT name FROM account_databases) AND name NOT IN (SELECT db_name FROM app_services)")
	return problems, err
}

// syncDatabaseServers does it when there is a server at all.
func (w *Worker) syncDatabaseServers() {
	var n int
	if w.Store.DB.QueryRow("SELECT COUNT(*) FROM database_servers").Scan(&n) != nil || n == 0 {
		return
	}
	if _, err := SyncDatabaseServers(w.Store, w.Agent); err != nil {
		log.Printf("database servers: %v", err)
	}
}

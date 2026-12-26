package worker

// Container apps in the database (docs/CONTAINERS.md): what an account may have, how a container is
// saved, sent to the agent, kept in a backup and restored. The API and a restore save through the
// same SaveContainer, so an uploaded archive gets nothing the form would refuse.

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"

	"otonopanel/v3/internal/containers"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

// ContainerForm is a container app as the form sends it.
type ContainerForm struct {
	containers.Spec
	Domain    string `json:"domain"`
	Template  string `json:"template"`
	LinkAppID int64  `json:"linkAppId"`
}

// ContainerLimits are the totals for all containers of one account.
type ContainerLimits struct {
	Apps     int `json:"maxApps"`
	MemoryMB int `json:"memoryMb"`
	CPUPct   int `json:"cpuPct"`
}

// DefaultContainerLimits are for a package without limits of its own.
var DefaultContainerLimits = ContainerLimits{Apps: 2, MemoryMB: 1024, CPUPct: 100}

// containerSecret binds a sealed value to its app: a number no user (positive) and no database
// server (small negative, DatabaseServerSecret) has.
func containerSecret(appID int64) int64 { return -(1<<40 + appID) }

// ContainersOn reports whether an administrator turned containers on for the account's server.
func ContainersOn(st *store.Store, accountID int64) (on bool) {
	_ = st.DB.QueryRow("SELECT n.containers FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?", accountID).Scan(&on)
	return on
}

// ContainerRegistries is the administrator's list of registries images may come from.
func ContainerRegistries(st *store.Store) []string {
	text, _ := st.Setting("containers.registries", containers.DefaultRegistries).(string)
	list, err := containers.Registries(text)
	if err != nil {
		list, _ = containers.Registries(containers.DefaultRegistries)
	}
	return list
}

// ContainerLimitsOf is what the account's package allows, and what its containers other than
// exceptApp take of it.
func ContainerLimitsOf(st *store.Store, accountID, exceptApp int64) (limit, used ContainerLimits, err error) {
	d := DefaultContainerLimits
	if err = st.DB.QueryRow(`SELECT COALESCE(l.max_apps,?),COALESCE(l.memory_mb,?),COALESCE(l.cpu_pct,?) FROM accounts a LEFT JOIN container_limits l ON l.package_id=a.package_id WHERE a.id=?`,
		d.Apps, d.MemoryMB, d.CPUPct, accountID).Scan(&limit.Apps, &limit.MemoryMB, &limit.CPUPct); err != nil {
		return
	}
	err = st.DB.QueryRow(`SELECT COUNT(*),COALESCE(SUM(c.memory_mb),0),COALESCE(SUM(c.cpu_pct),0) FROM app_containers c JOIN app_services s ON s.id=c.app_id WHERE s.account_id=? AND s.id<>?`,
		accountID, exceptApp).Scan(&used.Apps, &used.MemoryMB, &used.CPUPct)
	return
}

// fits refuses a container that goes over the package's totals. 0 in a package means none.
func (limit ContainerLimits) fits(used ContainerLimits, s containers.Spec) error {
	switch {
	case used.Apps+1 > limit.Apps:
		return fmt.Errorf("the package allows %d containers", limit.Apps)
	case used.MemoryMB+s.MemoryMB > limit.MemoryMB:
		return fmt.Errorf("the package allows %d MB of memory for all containers, %d MB are left", limit.MemoryMB, max(0, limit.MemoryMB-used.MemoryMB))
	case used.CPUPct+s.CPUPct > limit.CPUPct:
		return fmt.Errorf("the package allows %d%% CPU for all containers, %d%% are left", limit.CPUPct, max(0, limit.CPUPct-used.CPUPct))
	}
	return nil
}

// containerMu: the limits are counted and the row is written in one step.
var containerMu sync.Mutex

// checkContainerForm is every check that needs no database.
func checkContainerForm(f ContainerForm, registries []string) error {
	if err := f.Validate(); err != nil {
		return err
	}
	// The port 443 is the one a name without a port has.
	if r := containers.Registry(f.Image); !slices.Contains(registries, r) && !slices.Contains(registries, strings.TrimSuffix(r, ":443")) {
		return fmt.Errorf("images from %s are not allowed here; allowed: %s", r, strings.Join(registries, ", "))
	}
	if f.Template != "" {
		t, ok := containers.TemplateByKey(f.Template)
		if !ok {
			return errors.New("this ready app is not in the catalogue any more")
		}
		if f.MemoryMB < t.MinMemoryMB {
			return fmt.Errorf("%s needs at least %d MB of memory", t.Name, t.MinMemoryMB)
		}
	}
	if f.Domain != "" && containers.NoLogin(f.Template, f.Image) {
		return errors.New("this app has no sign-in of its own: on a domain everybody could use it. Leave the domain empty and connect another app to it")
	}
	return nil
}

// SaveContainer checks and stores a container: appID 0 makes a new one. A secret variable sent
// empty keeps the value it has; restored lets a new one be empty, to be entered before the start.
func SaveContainer(st *store.Store, accountID, appID int64, f ContainerForm, restored bool) (int64, error) {
	f.Image = containers.FullImage(f.Image)
	containerMu.Lock()
	defer containerMu.Unlock()
	registries, err := allowedRegistries(st, accountID)
	if err != nil {
		return 0, err
	}
	if err := checkContainerForm(f, registries); err != nil {
		return 0, err
	}
	limit, used, err := ContainerLimitsOf(st, accountID, appID)
	if err != nil {
		return 0, err
	}
	if err := limit.fits(used, f.Spec); err != nil {
		return 0, err
	}
	var link any
	if f.LinkAppID != 0 {
		var n int
		if err := st.DB.QueryRow("SELECT COUNT(*) FROM app_services WHERE id=? AND account_id=? AND port>0 AND id<>?", f.LinkAppID, accountID, appID).Scan(&n); err != nil {
			return 0, err
		}
		if n == 0 {
			return 0, errors.New("the app to connect to is not an app of this account")
		}
		link = f.LinkAppID
	}
	old := map[string]string{}
	if appID != 0 {
		c, err := loadContainer(st, appID)
		if err != nil {
			return 0, err
		}
		for _, e := range c.Env {
			if e.Secret {
				old[e.Name] = e.Value
			}
		}
	}
	for i, e := range f.Env {
		if !e.Secret {
			continue
		}
		if e.Value == "" {
			f.Env[i].Value = old[e.Name]
		}
		if f.Env[i].Value == "" && !restored {
			return 0, fmt.Errorf("enter a value for %s", e.Name)
		}
		if !security.TOTPKeyLoaded() {
			return 0, errors.New("the panel has no key to store secret values with: see docs/CONTAINERS.md")
		}
	}
	tx, err := st.DB.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	url := ""
	if f.Domain != "" {
		url = "http://" + f.Domain + "/"
	}
	var res sql.Result
	if appID == 0 {
		port, err := freeAppPort(tx)
		if err != nil {
			return 0, err
		}
		// In the statement too: the other apps take ports and domains without this lock.
		res, err = tx.Exec(`INSERT INTO app_services(account_id,name,runtime,port,app_root,domain,url,status)
			SELECT ?,?,'container',?,?,?,?,'queued' FROM DUAL WHERE NOT EXISTS (SELECT 1 FROM app_services WHERE port=? OR (?<>'' AND domain=? AND runtime IN ('node','python','ruby','container')))`,
			accountID, f.Name, port, "containers/"+f.Name, f.Domain, url, port, f.Domain, f.Domain)
		if store.IsDuplicate(err) {
			return 0, errors.New("another app of this account has this name")
		}
		if err != nil {
			return 0, err
		}
		appID, _ = res.LastInsertId()
	} else {
		// The name stays: it names the unit and the data folder.
		if res, err = tx.Exec(`UPDATE app_services SET domain=?,url=?,status='queued',last_error='' WHERE id=? AND account_id=? AND runtime='container' AND status<>'queued'
			AND NOT EXISTS (SELECT 1 FROM (SELECT id,domain FROM app_services WHERE runtime IN ('node','python','ruby','container')) o WHERE ?<>'' AND o.domain=? AND o.id<>?)`, f.Domain, url, appID, accountID, f.Domain, f.Domain, appID); err != nil {
			return 0, err
		}
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, errors.New("another app serves this domain, or this container is being changed: try again in a moment")
	}
	env := slices.Clone(f.Env)
	for i, e := range env {
		if e.Secret && e.Value != "" {
			if env[i].Value, err = security.SealTOTP(containerSecret(appID), e.Value); err != nil {
				return 0, err
			}
		}
	}
	envJSON, _ := json.Marshal(env)
	volumeJSON, _ := json.Marshal(f.Volumes)
	if _, err := tx.Exec(`INSERT INTO app_containers(app_id,image,container_port,run_as,memory_mb,cpu_pct,env,volumes,template,link_app_id) VALUES (?,?,?,?,?,?,?,?,?,?)
		ON DUPLICATE KEY UPDATE image=VALUES(image),container_port=VALUES(container_port),run_as=VALUES(run_as),memory_mb=VALUES(memory_mb),cpu_pct=VALUES(cpu_pct),env=VALUES(env),volumes=VALUES(volumes),link_app_id=VALUES(link_app_id)`,
		appID, f.Image, f.Port, f.RunAs, f.MemoryMB, f.CPUPct, envJSON, volumeJSON, f.Template, link); err != nil {
		return 0, err
	}
	return appID, tx.Commit()
}

// freeAppPort picks a port of the apps' range no app has, from the top: people who choose one by
// hand start at 30000.
func freeAppPort(tx *sql.Tx) (int, error) {
	rows, err := tx.Query("SELECT port FROM app_services WHERE port>0")
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	taken := map[int]bool{}
	for rows.Next() {
		var p int
		if err := rows.Scan(&p); err != nil {
			return 0, err
		}
		taken[p] = true
	}
	for p := 32767; p >= 30000; p-- {
		if !taken[p] {
			return p, rows.Err()
		}
	}
	return 0, errors.New("no app port is free on this server")
}

// storedContainer is a container with its secrets opened.
type storedContainer struct {
	ContainerForm
	ID, AccountID    int64
	HostPort         int
	LinkPort         int
	LinkName, Status string
	RegistryUser     string // only for a backup
}

func loadContainer(st *store.Store, appID int64) (storedContainer, error) {
	c := storedContainer{ID: appID}
	var env, volumes []byte
	if err := st.DB.QueryRow(`SELECT s.account_id,s.name,s.port,s.domain,s.status,c.image,c.container_port,c.run_as,c.memory_mb,c.cpu_pct,c.env,c.volumes,c.template,COALESCE(c.link_app_id,0),COALESCE(l.port,0),COALESCE(l.name,'')
		FROM app_services s JOIN app_containers c ON c.app_id=s.id LEFT JOIN app_services l ON l.id=c.link_app_id WHERE s.id=?`, appID).Scan(
		&c.AccountID, &c.Name, &c.HostPort, &c.Domain, &c.Status, &c.Image, &c.Port, &c.RunAs, &c.MemoryMB, &c.CPUPct, &env, &volumes, &c.Template, &c.LinkAppID, &c.LinkPort, &c.LinkName); err != nil {
		return c, err
	}
	if err := errors.Join(json.Unmarshal(env, &c.Env), json.Unmarshal(volumes, &c.Volumes)); err != nil {
		return c, err
	}
	for i, e := range c.Env {
		if e.Secret && e.Value != "" {
			value, err := security.OpenTOTP(containerSecret(appID), e.Value)
			if err != nil { // the panel's key changed: the owner enters the value again
				log.Printf("container %d: the value of %s: %v", appID, e.Name, err)
			}
			c.Env[i].Value = value
		}
	}
	return c, nil
}

// containerOrder is the payload of container.deploy.
func containerOrder(c storedContainer, username, home string, pull bool) (map[string]any, error) {
	for _, e := range c.Env {
		if e.Secret && e.Value == "" {
			return nil, fmt.Errorf("enter the value of %s again (Change), a backup does not hold secret values", e.Name)
		}
	}
	return map[string]any{"username": username, "homeDir": home, "id": c.ID, "name": c.Name, "image": c.Image, "port": c.HostPort, "containerPort": c.Port, "runAs": c.RunAs,
		"memoryMb": c.MemoryMB, "cpuPct": c.CPUPct, "env": containers.RuntimeEnv(c.Template, c.Domain, c.LinkPort, c.Env), "volumes": c.Volumes, "linkPort": c.LinkPort, "pull": pull}, nil
}

// jobContainerDeploy pulls the image of a container and starts it with its current settings.
func (w *Worker) jobContainerDeploy(j *job) {
	appID := j.payload.AppID
	failed := func(err error) {
		_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error=? WHERE id=?", strings.ToValidUTF8(truncate(err.Error(), 1000), ""), appID)
		j.fail(err.Error())
	}
	c, err := loadContainer(w.Store, appID)
	var username, home, endpoint string
	if err == nil {
		err = w.Store.DB.QueryRow("SELECT a.username,a.home_dir,n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?", c.AccountID).Scan(&username, &home, &endpoint)
	}
	var order map[string]any
	if err == nil {
		order, err = containerOrder(c, username, home, j.payload.Action == "update")
	}
	if err == nil {
		err = addLogin(w.Store, c.AccountID, order)
	}
	if err != nil {
		failed(err)
		return
	}
	w.background(j.finish, func() {
		if _, err := w.Agent.Call(endpoint, "container.deploy", order); err != nil {
			failed(err)
			return
		}
		_, _ = w.Store.DB.Exec("UPDATE app_services SET status='active',last_error='' WHERE id=?", appID)
		w.queueAppSites(appID)
		j.done()
	})
}

// jobContainerInstall installs Podman on one server and turns containers on there.
func (w *Worker) jobContainerInstall(j *job) {
	nodeID := j.payload.NodeID
	var endpoint string
	if err := w.Store.DB.QueryRow("SELECT endpoint FROM nodes WHERE id=? AND status<>'joining' AND role NOT IN ('dns','panel')", nodeID).Scan(&endpoint); err != nil {
		j.fail("the server to install Podman on has no accounts, or is not in the panel any more")
		return
	}
	w.background(j.finish, func() {
		_, err := w.Agent.Call(endpoint, "container.engine", map[string]any{"action": "install"})
		if err == nil {
			_, err = w.Store.DB.Exec("UPDATE nodes SET containers=1 WHERE id=?", nodeID)
		}
		if err != nil {
			j.fail(err.Error())
			return
		}
		j.done()
	})
}

// backupContainers is the list a backup keeps. An archive can be downloaded, so the values of
// secret variables and the passwords of registries stay out of it.
func (w *Worker) backupContainers(accountID int64) []any {
	out := []any{}
	ids, err := w.containerIDs(accountID)
	if err != nil {
		log.Printf("backup of account %d: containers: %v", accountID, err)
	}
	logins, err := RegistryLogins(w.Store, accountID)
	if err != nil {
		log.Printf("backup of account %d: registry logins: %v", accountID, err)
	}
	for _, id := range ids {
		c, err := loadContainer(w.Store, id)
		if err != nil {
			log.Printf("backup of account %d: container %d: %v", accountID, id, err)
			continue
		}
		for _, l := range logins {
			if l.Registry == containers.LoginHost(c.Image) {
				c.RegistryUser = l.Username
			}
		}
		out = append(out, containerRecord(c))
	}
	return out
}

func containerRecord(c storedContainer) map[string]any {
	env := slices.Clone(c.Env)
	for i := range env {
		if env[i].Secret {
			env[i].Value = ""
		}
	}
	return map[string]any{"name": c.Name, "image": c.Image, "containerPort": c.Port, "runAs": c.RunAs, "memoryMb": c.MemoryMB, "cpuPct": c.CPUPct, "env": env,
		"volumes": c.Volumes, "domain": c.Domain, "template": c.Template, "link": c.LinkName, "stopped": c.Status == "stopped", "registryUser": c.RegistryUser}
}

// containerIDs lists an account's containers, the ones others connect to first.
func (w *Worker) containerIDs(accountID int64) ([]int64, error) {
	rows, err := w.Store.DB.Query("SELECT s.id FROM app_services s JOIN app_containers c ON c.app_id=s.id WHERE s.account_id=? ORDER BY c.link_app_id IS NOT NULL,s.id", accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// restoreContainers makes the containers of a backup again and starts all that ran. One the
// account still has keeps its settings and starts again on the restored data. The images are pulled.
func (w *Worker) restoreContainers(accountID int64, saved any) []string {
	notes := []string{}
	if !ContainersOn(w.Store, accountID) {
		// A server that was installed again: the rows still say "active", and nothing runs there.
		if _, err := w.Store.DB.Exec(`UPDATE app_services s JOIN app_containers c ON c.app_id=s.id SET s.status='failed',s.last_error='containers were off on this server at the restore: start it'
			WHERE s.account_id=? AND s.status<>'stopped'`, accountID); err != nil {
			notes = append(notes, "containers ("+err.Error()+")")
		}
		if len(anyList(saved)) > 0 {
			notes = append(notes, "containers (they are off on this server)")
		}
		return notes
	}
	if list := anyList(saved); len(list) > 0 {
		features, err := w.Store.EffectiveFeatures(accountID)
		if err != nil || !features["containers"] {
			return []string{"containers (they are off in the account's feature list)"}
		}
		for _, raw := range list {
			if note := w.restoreContainer(accountID, raw); note != "" {
				notes = append(notes, note)
			}
		}
	}
	ids, err := w.containerIDs(accountID)
	if err != nil {
		return append(notes, "containers ("+err.Error()+")")
	}
	for _, id := range ids {
		// The job first: without one the row would wait for ever. A new row says "queued" already.
		_, err := w.Store.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'container.deploy','queued',JSON_OBJECT('appId',id) FROM app_services WHERE id=? AND status<>'stopped'`, id)
		if err == nil {
			_, err = w.Store.DB.Exec("UPDATE app_services SET status='queued' WHERE id=? AND status<>'stopped'", id)
		} else {
			_, _ = w.Store.DB.Exec("UPDATE app_services SET status='failed',last_error='not started after the restore: start it' WHERE id=? AND status<>'stopped'", id)
		}
		if err != nil {
			notes = append(notes, "containers ("+err.Error()+")")
		}
	}
	return notes
}

func (w *Worker) restoreContainer(accountID int64, raw any) string {
	var f struct {
		ContainerForm
		Link         string `json:"link"`
		Stopped      bool   `json:"stopped"`
		RegistryUser string `json:"registryUser"`
	}
	text, _ := json.Marshal(raw)
	if err := json.Unmarshal(text, &f); err != nil {
		return "a container (its record cannot be read)"
	}
	label := fmt.Sprintf("container %q", f.Name)
	var n int
	if err := w.Store.DB.QueryRow("SELECT COUNT(*) FROM app_services WHERE account_id=? AND name=?", accountID, f.Name).Scan(&n); err != nil {
		return label + " (" + err.Error() + ")"
	}
	if n > 0 {
		return ""
	}
	note := ""
	f.LinkAppID = 0
	if f.Link != "" && w.Store.DB.QueryRow("SELECT id FROM app_services WHERE account_id=? AND name=? AND port>0", accountID, f.Link).Scan(&f.LinkAppID) != nil {
		note = label + " (the app it was connected to is not there)"
	}
	if f.Domain != "" {
		stack, _ := w.Store.Setting("web.stack", "").(string)
		var nodeStack string // set for a server besides the panel's own
		if w.Store.DB.QueryRow("SELECT n.web_stack FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=? AND n.is_local=0", accountID).Scan(&nodeStack) == nil {
			stack = nodeStack
		}
		if err := w.Store.DB.QueryRow("SELECT COUNT(*) FROM sites WHERE account_id=? AND domain=? AND site_type NOT IN ('redirect','alias')", accountID, f.Domain).Scan(&n); err != nil || n == 0 || stack == "lsws" {
			f.Domain, note = "", label+" (its domain cannot serve it here: choose one)"
		}
	}
	registry := restoreLogin(w.Store, accountID, containers.FullImage(f.Image), f.RegistryUser)
	id, err := SaveContainer(w.Store, accountID, 0, f.ContainerForm, true)
	if err != nil {
		return label + " (" + err.Error() + ")"
	}
	again := []string{}
	if slices.ContainsFunc(f.Env, func(e containers.Env) bool { return e.Secret }) {
		again = append(again, "its secret values")
	}
	if registry != "" {
		again = append(again, "the login for the registry "+registry)
	}
	if len(again) > 0 {
		note = label + " (enter " + strings.Join(again, " and ") + " again, then start it)"
		f.Stopped = true
	}
	if f.Stopped {
		_, _ = w.Store.DB.Exec("UPDATE app_services SET status='stopped' WHERE id=?", id)
	}
	return note
}

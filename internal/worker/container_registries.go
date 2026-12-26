package worker

// Private registries and imported compose files (docs/CONTAINERS.md). A login is sealed in the
// database like a container's secret variables: the deploy job names only the container, and the
// worker opens the login when it sends the order to the agent.

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"slices"
	"strings"

	"otonopanel/v3/internal/containers"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/store"
)

const maxRegistryLogins = 20

// registrySecret binds a sealed password to its login; no container (containerSecret) has the number.
func registrySecret(id int64) int64 { return -(1<<42 + id) }

// PrivateRegistriesOn reports whether an administrator lets accounts use registries of their own.
func PrivateRegistriesOn(st *store.Store) bool {
	on, _ := st.Setting("containers.private_registries", false).(bool)
	return on
}

// RegistryLogin is a stored login without its password. Ready is false after a restore, until the
// password is entered again.
type RegistryLogin struct {
	ID       int64  `json:"id"`
	Registry string `json:"registry"`
	Username string `json:"username"`
	Ready    bool   `json:"ready"`
}

// RegistryLogins lists the logins of an account.
func RegistryLogins(st *store.Store, accountID int64) ([]RegistryLogin, error) {
	rows, err := st.DB.Query("SELECT id,registry,username,secret<>'' FROM container_registries WHERE account_id=? ORDER BY registry", accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RegistryLogin{}
	for rows.Next() {
		var l RegistryLogin
		if err := rows.Scan(&l.ID, &l.Registry, &l.Username, &l.Ready); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// allowedRegistries are the registries an account's images may come from: the administrator's, and
// the ones it has a login for while private registries are on.
func allowedRegistries(st *store.Store, accountID int64) ([]string, error) {
	list := ContainerRegistries(st)
	if !PrivateRegistriesOn(st) {
		return list, nil
	}
	logins, err := RegistryLogins(st, accountID)
	for _, l := range logins {
		list = append(list, l.Registry)
	}
	return list, err
}

// panelAddresses are the addresses of the panel's servers, which no private registry may have.
func panelAddresses(st *store.Store) ([]string, error) {
	rows, err := st.DB.Query("SELECT address FROM nodes WHERE address<>'' UNION SELECT endpoint FROM nodes WHERE is_local=0 UNION SELECT ip_address FROM accounts WHERE ip_address<>''")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		if u, err := url.Parse(a); err == nil && u.Hostname() != "" { // an endpoint
			a = u.Hostname()
		} else if host, _, err := net.SplitHostPort(a); err == nil {
			a = host
		}
		out = append(out, a)
	}
	// This server's own: its row has no address, and its containers may all be elsewhere.
	own, err := net.InterfaceAddrs()
	for _, a := range own {
		if n, ok := a.(*net.IPNet); ok {
			out = append(out, n.IP.String())
		}
	}
	return out, errors.Join(err, rows.Err())
}

// SaveRegistryLogin stores a login, or replaces the one the account has for this registry.
func SaveRegistryLogin(st *store.Store, accountID int64, l containers.Login) (int64, error) {
	if !PrivateRegistriesOn(st) {
		return 0, errors.New("private registries are not turned on for this server")
	}
	var err error
	if l.Registry, err = containers.RegistryHost(l.Registry); err != nil {
		return 0, err
	}
	if err := l.Validate(); err != nil {
		return 0, err
	}
	if !security.TOTPKeyLoaded() {
		return 0, errors.New("the panel has no key to store secret values with: see docs/CONTAINERS.md")
	}
	panel, err := panelAddresses(st)
	if err != nil {
		return 0, err
	}
	if err := containers.CheckRegistryAddresses(l.Registry, panel, nil); err != nil {
		return 0, err
	}
	containerMu.Lock()
	defer containerMu.Unlock()
	var others int
	if err := st.DB.QueryRow("SELECT COUNT(*) FROM container_registries WHERE account_id=? AND registry<>?", accountID, l.Registry).Scan(&others); err != nil {
		return 0, err
	}
	if others >= maxRegistryLogins {
		return 0, fmt.Errorf("an account can have %d logins", maxRegistryLogins)
	}
	tx, err := st.DB.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.Exec("INSERT INTO container_registries(account_id,registry,username,secret) VALUES (?,?,?,'') ON DUPLICATE KEY UPDATE id=LAST_INSERT_ID(id),username=VALUES(username)", accountID, l.Registry, l.Username)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	sealed, err := security.SealTOTP(registrySecret(id), l.Password) // bound to the row, so after the insert
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec("UPDATE container_registries SET secret=? WHERE id=? AND account_id=?", sealed, id, accountID); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// DeleteRegistryLogin deletes a login of the account. One that containers use stays, and usedBy names
// them: without it their image could not be downloaded again.
func DeleteRegistryLogin(st *store.Store, accountID, id int64) (registry string, usedBy []string, err error) {
	containerMu.Lock()
	defer containerMu.Unlock()
	if err = st.DB.QueryRow("SELECT registry FROM container_registries WHERE id=? AND account_id=?", id, accountID).Scan(&registry); err != nil {
		return "", nil, err
	}
	rows, err := st.DB.Query("SELECT s.name,c.image FROM app_services s JOIN app_containers c ON c.app_id=s.id WHERE s.account_id=? ORDER BY s.name", accountID)
	if err != nil {
		return registry, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name, image string
		if err := rows.Scan(&name, &image); err != nil {
			return registry, nil, err
		}
		if containers.LoginHost(image) == registry {
			usedBy = append(usedBy, name)
		}
	}
	if err := rows.Err(); err != nil || len(usedBy) > 0 {
		return registry, usedBy, err
	}
	_, err = st.DB.Exec("DELETE FROM container_registries WHERE id=? AND account_id=?", id, accountID)
	return registry, nil, err
}

// loginFor is the login an image of the account is pulled with, nil without one.
func loginFor(st *store.Store, accountID int64, image string) (*containers.Login, error) {
	logins, err := RegistryLogins(st, accountID)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(logins, func(l RegistryLogin) bool { return l.Registry == containers.LoginHost(image) })
	if i < 0 {
		return nil, nil
	}
	l := logins[i]
	open := slices.Contains(ContainerRegistries(st), l.Registry) // everybody may pull from it, without a login
	if !PrivateRegistriesOn(st) {
		if open {
			return nil, nil
		}
		return nil, fmt.Errorf("private registries are turned off on this server, and the image comes from %s", l.Registry)
	}
	var sealed, password string
	if err := st.DB.QueryRow("SELECT secret FROM container_registries WHERE id=? AND account_id=?", l.ID, accountID).Scan(&sealed); err != nil {
		return nil, err
	}
	if sealed != "" {
		if password, err = security.OpenTOTP(registrySecret(l.ID), sealed); err != nil { // the panel's key changed
			log.Printf("registry login %d: %v", l.ID, err)
			password = ""
		}
	}
	if password == "" {
		if open {
			return nil, nil
		}
		return nil, fmt.Errorf("enter the login for %s again (Private registries), a backup does not hold it", l.Registry)
	}
	return &containers.Login{Registry: l.Registry, Username: l.Username, Password: password}, nil
}

// addLogin puts the login of the image's registry, if there is one, into the agent's order.
func addLogin(st *store.Store, accountID int64, order map[string]any) error {
	login, err := loginFor(st, accountID, fmt.Sprint(order["image"]))
	if err != nil || login == nil {
		return err
	}
	panel, err := panelAddresses(st)
	if err != nil {
		return err
	}
	order["registryLogin"], order["panelAddresses"] = login, panel
	return nil
}

// restoreLogin makes the login of a restored container's registry again, without its password. It
// returns the registry when that must be entered before the container can start.
func restoreLogin(st *store.Store, accountID int64, image, username string) string {
	l := containers.Login{Registry: containers.LoginHost(image), Username: username, Password: "-"}
	if username == "" || !PrivateRegistriesOn(st) || l.Validate() != nil {
		return ""
	}
	if _, err := st.DB.Exec(`INSERT IGNORE INTO container_registries(account_id,registry,username,secret) SELECT ?,?,?,'' FROM DUAL
		WHERE (SELECT COUNT(*) FROM container_registries WHERE account_id=?)<?`, accountID, l.Registry, username, accountID, maxRegistryLogins); err != nil {
		log.Printf("restore of account %d: registry login: %v", accountID, err)
	}
	if slices.Contains(ContainerRegistries(st), l.Registry) { // loginFor pulls from it without a login
		return ""
	}
	var ready bool
	if err := st.DB.QueryRow("SELECT secret<>'' FROM container_registries WHERE account_id=? AND registry=?", accountID, l.Registry).Scan(&ready); err == nil && ready {
		return ""
	}
	return l.Registry
}

// CheckCompose checks the containers of a compose file as a whole, before the first one is stored:
// registries, the package's limits, names in use.
func CheckCompose(st *store.Store, accountID int64, apps []containers.ComposeApp) error {
	registries, err := allowedRegistries(st, accountID)
	if err != nil {
		return err
	}
	limit, used, err := ContainerLimitsOf(st, accountID, 0)
	if err != nil {
		return err
	}
	for _, app := range apps {
		err := checkContainerForm(ContainerForm{Spec: app.Spec}, registries)
		if err == nil {
			err = limit.fits(used, app.Spec)
		}
		var n int
		if err == nil {
			err = st.DB.QueryRow("SELECT COUNT(*) FROM app_services WHERE account_id=? AND name=?", accountID, app.Name).Scan(&n)
		}
		if err == nil && n > 0 {
			err = errors.New("another app of this account has this name")
		}
		if err == nil && !security.TOTPKeyLoaded() && slices.ContainsFunc(app.Env, func(e containers.Env) bool { return e.Secret }) {
			err = errors.New("the panel has no key to store secret values with: see docs/CONTAINERS.md")
		}
		if err != nil {
			return fmt.Errorf("%s: %w", app.Name, err)
		}
		used.Apps, used.MemoryMB, used.CPUPct = used.Apps+1, used.MemoryMB+app.MemoryMB, used.CPUPct+app.CPUPct
	}
	return nil
}

// SaveCompose stores the containers of a compose file in their start order, all or none. The caller
// queues their deploys in the same order: an account's jobs run one after another.
func SaveCompose(st *store.Store, accountID int64, apps []containers.ComposeApp) ([]int64, error) {
	if err := CheckCompose(st, accountID, apps); err != nil {
		return nil, err
	}
	ids, byName := []int64{}, map[string]int64{}
	for _, app := range apps {
		id, err := SaveContainer(st, accountID, 0, ContainerForm{Spec: app.Spec, LinkAppID: byName[app.Link]}, false)
		if err != nil {
			errs := []string{app.Name + ": " + err.Error()}
			for _, saved := range slices.Backward(ids) { // nothing was sent to the server yet
				if _, err := st.DB.Exec("DELETE FROM app_services WHERE id=? AND account_id=?", saved, accountID); err != nil {
					errs = append(errs, err.Error())
				}
			}
			return nil, errors.New(strings.Join(errs, "; "))
		}
		ids, byName[app.Name] = append(ids, id), id
	}
	return ids, nil
}

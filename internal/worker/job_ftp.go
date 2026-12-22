// Jobs on FTP logins and the FTP server.

package worker

import (
	"strconv"
)

// jobFTPDelete removes an FTP login.
func (w *Worker) jobFTPDelete(j *job) {
	// On the account's server; a job without an account (queued by an older panel) on the panel's.
	var endpoint string
	err := w.Store.DB.QueryRow("SELECT n.endpoint FROM accounts a JOIN nodes n ON n.id=a.node_id WHERE a.id=?", j.payload.AccountID).Scan(&endpoint)
	if j.payload.AccountID == 0 {
		err = w.Store.ControlEndpoint(&endpoint)
	}
	if err != nil {
		j.fail(err.Error())
		return
	}
	if _, err := w.Agent.Call(endpoint, "ftp.delete", map[string]any{"username": j.payload.Username}); err != nil {
		j.fail(err.Error())
		return
	}
	j.done()
}

// jobFTPSettings writes the FTP server's limits and banner.
func (w *Worker) jobFTPSettings(j *job) {
	var endpoint string
	if err := w.Store.ControlEndpoint(&endpoint); err != nil {
		j.fail(err.Error())
		return
	}
	tls := "required"
	if j.payload.TLSOptional {
		tls = "optional"
	}
	call := map[string]any{
		"maxClients": strconv.Itoa(j.payload.MaxClients), "maxPerIP": strconv.Itoa(j.payload.MaxPerIP),
		"passiveMin": strconv.Itoa(j.payload.PassiveMin), "passiveMax": strconv.Itoa(j.payload.PassiveMax),
		"banner": j.payload.Banner, "tls": tls,
	}
	if _, err := w.Agent.Call(endpoint, "ftp.settings", call); err != nil {
		j.fail(err.Error())
		return
	}
	w.toOtherServers(j, "ftp.settings", "ftp.settings", call)
	j.done()
}

// jobFTPCreate creates an FTP login.
func (w *Worker) jobFTPCreate(j *job) {
	var username, home, systemUser, accountHome, endpoint string
	if err := w.Store.DB.QueryRow(`SELECT f.username,f.home_dir,a.username,a.home_dir,n.endpoint FROM ftp_accounts f JOIN accounts a ON a.id=f.account_id JOIN nodes n ON n.id=a.node_id WHERE f.id=?`, j.payload.FTPID).Scan(&username, &home, &systemUser, &accountHome, &endpoint); err != nil {
		j.fail(err.Error())
		return
	}
	if _, err := w.Agent.Call(endpoint, "ftp.create", map[string]any{"username": username, "homeDir": home, "systemUser": systemUser, "accountHome": accountHome, "password": j.payload.Password}); err != nil {
		j.fail(err.Error())
		return
	}
	_, _ = w.Store.DB.Exec("UPDATE ftp_accounts SET status='active' WHERE id=?", j.payload.FTPID)
	j.done()
}

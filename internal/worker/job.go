package worker

import (
	"fmt"
	"strings"

	"otonopanel/v3/internal/notify"
)

// job is one row of the jobs table while it runs. A handler reads its payload, calls the
// agent, stores the result, and ends the job once with done, fail or finish.
type job struct {
	worker  *Worker
	id      int64
	kind    string // the type column, such as "site.apply"
	raw     []byte // the payload as stored, for handlers with fields of their own
	payload jobPayload
	log     *jobLog
}

// done ends the job as completed.
func (j *job) done() { j.finish("completed", "") }

// fail ends the job as failed; only administrators see the message, on the Jobs page.
func (j *job) fail(message string) { j.finish("failed", message) }

// finish records the result. The message of a completed job (a step that did not work) goes
// into the error column too: only administrators see it there.
func (j *job) finish(status, message string) {
	db := j.worker.Store.DB
	lastActive.Delete(j.id)
	if len(message) > 60000 { // the column is TEXT: a longer one would leave the job running for ever
		message = strings.ToValidUTF8(message[:60000], "") + " ..."
	}
	if databaseJobs[j.kind] {
		j.worker.syncDatabaseServers()
	}
	if status == "completed" {
		j.log.step("done")
	} else {
		j.log.step("failed") // the error text can hold secrets: it stays in the job's error column
	}
	// Passwords, private keys (privateKey, key) and the cPanel token are needed only by this run; a job
	// row is kept for the Jobs page, so they must not stay in it. MariaDB ignores
	// paths that are not there.
	_, _ = db.Exec(`UPDATE jobs SET payload=JSON_REMOVE(payload,'$.password','$.passwordHash','$.privateKey','$.key','$.token','$.adminPassword') WHERE id=? AND JSON_VALID(payload)`, j.id)
	if status == "completed" {
		_, _ = db.Exec(`UPDATE jobs SET status='completed', finished_at=UTC_TIMESTAMP(3), error=NULLIF(?,'') WHERE id=?`, message, j.id)
		return
	}
	_, _ = db.Exec(`UPDATE jobs SET status='failed', finished_at=UTC_TIMESTAMP(3), error=? WHERE id=?`, message, j.id)
	// The error text can hold secrets (e.g. a failed wp-cli command line), so it stays on the Jobs page.
	notify.Admin(db, "job_failed", fmt.Sprintf("job %d (%s) failed", j.id, j.kind), fmt.Sprintf("Job %d (%s) failed. See the Jobs page for details.", j.id, j.kind))
}

// offLoop runs a handler in a long-job slot (background): one agent call of a backup, a
// restore, an upload or a mailbox move can take hours, and the job loop would run nothing
// else meanwhile. The type must be in longJobTypesSQL; the account's other jobs still wait
// for it (nextJobQuery).
func offLoop(handler func(*Worker, *job)) func(*Worker, *job) {
	return func(w *Worker, j *job) { w.background(j.finish, func() { handler(w, j) }) }
}

// writes notes that an import begins to change something here: after a restart it is not started again
// by itself (requeueInterrupted).
func (j *job) writes() error {
	_, err := j.worker.Store.DB.Exec(`UPDATE jobs SET payload=JSON_SET(payload,'$.writes',1) WHERE id=?`, j.id)
	return err
}

// jobHandlers names the method that runs each job type. Most end the job themselves.
// Handlers that call background return at once and end it from their goroutine.
// account.move stays running until pollMoves ends it, and panel.update can put itself
// back in the queue.
var jobHandlers = map[string]func(*Worker, *job){
	"container.deploy":  (*Worker).jobContainerDeploy,
	"container.install": (*Worker).jobContainerInstall,
	"panel.setup":       offLoop((*Worker).jobPanelSetup),
	"server.hosting":    offLoop((*Worker).jobServerHosting),
	"node.webmail":      offLoop((*Worker).jobNodeWebmail),
	"account.convert":   (*Worker).jobAccountConvert,
	"account.dblock":    (*Worker).jobAccountDBLock,
	"account.ip":        (*Worker).jobAccountIP,
	"account.move":      (*Worker).jobAccountMove,
	"account.package":   (*Worker).jobAccountPackage,
	"account.provision": (*Worker).jobAccountProvision,
	"account.quota":     (*Worker).jobAccountQuota,
	"account.rename":    (*Worker).jobAccountRename,
	"account.resources": (*Worker).jobAccountResources,
	"account.suspend":   (*Worker).jobAccountState,
	"account.terminate": (*Worker).jobAccountState,
	"account.transfer":  offLoop((*Worker).jobAccountTransfer), // transfer.go

	"account.transfer.clean": offLoop((*Worker).jobAccountTransferClean),
	"account.transfer.undo":  offLoop((*Worker).jobAccountTransferUndo),

	"account.unsuspend": (*Worker).jobAccountState,

	"app.deploy": (*Worker).jobAppDeploy,

	"autossl.scan": (*Worker).jobAutoSSLScan,

	"backup.create":    offLoop((*Worker).jobBackupCreate),
	"backup.fetch":     offLoop((*Worker).jobBackupFetch), // job_backup_fetch.go
	"backup.restore":   offLoop((*Worker).jobBackupRestore),
	"backup.retention": (*Worker).jobBackupRetention,
	"backup.schedule":  (*Worker).jobBackupSchedule,
	"backup.upload":    offLoop((*Worker).jobBackupUpload),

	"catalog.install": (*Worker).jobCatalogInstall,

	"database.create":         (*Worker).jobDatabaseCreate,
	"database.delete":         (*Worker).jobDatabaseDelete,
	"database.move":           offLoop((*Worker).jobDatabaseMove), // job_database_move.go
	"database.move.clean":     (*Worker).jobDatabaseMoveClean,
	"database.password":       (*Worker).jobDatabasePassword,
	"database.rename":         (*Worker).jobDatabaseRename,
	"database.remote":         (*Worker).jobDatabaseRemote,
	"database.remote-service": (*Worker).jobDatabaseRemoteService,

	"dns.apply": (*Worker).jobDNSApply,

	"drift.check": (*Worker).jobDriftCheck,

	"ftp.create":   (*Worker).jobFTPCreate,
	"ftp.delete":   (*Worker).jobFTPDelete,
	"ftp.settings": (*Worker).jobFTPSettings,

	"geoip.update": (*Worker).jobGeoIPUpdate,

	"git.deploy": (*Worker).jobGitDeploy,

	"lscache.purge": (*Worker).jobLSCachePurge,

	"mail.archive":        (*Worker).jobMailArchive,
	"mail.auth":           (*Worker).jobMailAuth,
	"mail.cleanup":        (*Worker).jobMailCleanup,
	"mail.domain":         (*Worker).jobMailDomain,
	"mail.forwarder":      (*Worker).jobMailForwarder,
	"mail.home.move":      offLoop((*Worker).jobMailHomeMove),
	"mail.import":         (*Worker).jobMailImport,
	"mail.list":           (*Worker).jobMailList,
	"mail.mailbox":        (*Worker).jobMailMailbox,
	"mail.mailbox.delete": (*Worker).jobMailMailboxDelete,
	"mail.mailbox.quota":  (*Worker).jobMailMailboxQuota,
	"mail.routing":        (*Worker).jobMailRouting,
	"mail.scanners":       (*Worker).jobMailScanners,
	"mail.security":       (*Worker).jobMailSecurity,
	"mail.senderips":      (*Worker).jobMailSenderIPs,
	"mail.sieve":          (*Worker).jobMailSieve,
	"mail.tls":            (*Worker).jobMailTLS,

	"migration.restore":  (*Worker).jobMigrationRestore,
	"migration.transfer": (*Worker).jobMigrationTransfer,

	"panel.backup.upload": offLoop((*Worker).jobPanelBackupUpload),
	"panel.update":        (*Worker).jobPanelUpdate,

	"mariadb.upgrade": (*Worker).jobMariadbUpgrade,

	"network.move": (*Worker).jobNetworkMove,

	"php.configure": (*Worker).jobPHPConfigure,
	"php.extension": (*Worker).jobPHPExtension,

	"site.apply":  (*Worker).jobSiteApply,
	"site.delete": (*Worker).jobSiteDelete,

	"software.module": (*Worker).jobSoftwareModule,

	"ssl.hostname": (*Worker).jobSSLHostname,
	"ssl.install":  (*Worker).jobSSLCertificate,
	"ssl.issue":    (*Worker).jobSSLCertificate,

	"web.pages": (*Worker).jobWebPages,
	"web.stack": (*Worker).jobWebStack,
	"node.php":  (*Worker).jobNodePHP,

	"webdisk.sync": (*Worker).jobWebDiskSync,

	"wordpress.extension": (*Worker).jobWordPressExtension,
	"wordpress.install":   (*Worker).jobWordPressInstall,
	"wordpress.lscache":   (*Worker).jobLSCachePlugin,
	"wordpress.push":      (*Worker).jobWordPressPush,
	"wordpress.staging":   (*Worker).jobWordPressManage,
	"wordpress.update":    (*Worker).jobWordPressManage,
}

// jobPayload is the union of the fields of every job type; each handler reads its own.
type jobPayload struct {
	NodeID         int64          `json:"nodeId"`
	NextNodes      []int64        `json:"nextNodes"` // web.stack: the servers to switch after this one
	ForAll         bool           `json:"forAll"`    // web.stack: the choice for all servers, kept when the last one is switched
	AccountID      int64          `json:"accountId"`
	BackupID       int64          `json:"backupId"`
	Recreate       bool           `json:"recreate"`
	RestoreBackup  int64          `json:"restoreBackupId"`
	Tier           string         `json:"tier"`
	ZoneID         int64          `json:"zoneId"`
	CertificateID  int64          `json:"certificateId"`
	FTPID          int64          `json:"ftpId"`
	Password       string         `json:"password"`
	PasswordHash   string         `json:"passwordHash"`
	MailDomainID   int64          `json:"mailDomainId"`
	MailboxID      int64          `json:"mailboxId"`
	ForwarderID    int64          `json:"forwarderId"`
	Script         string         `json:"script"`
	Source         string         `json:"source"`
	Destination    string         `json:"destination"`
	Remove         bool           `json:"remove"`
	Spamassassin   bool           `json:"spamassassin"`
	Greylisting    bool           `json:"greylisting"`
	Boxtrapper     bool           `json:"boxtrapper"`
	Mailscanner    bool           `json:"mailscanner"`
	Spam           *bool          `json:"spam"`
	Antivirus      *bool          `json:"antivirus"`
	Stack          string         `json:"stack"`
	ArchiveAddress string         `json:"archiveAddress"`
	MaxClients     int            `json:"maxClients"`
	MaxPerIP       int            `json:"maxPerIP"`
	PassiveMin     int            `json:"passiveMin"`
	PassiveMax     int            `json:"passiveMax"`
	Banner         string         `json:"banner"`
	TLSOptional    bool           `json:"tlsOptional"`
	Staging        bool           `json:"staging"`
	SiteID         int64          `json:"siteId"`
	SiteIDs        []int64        `json:"siteIds"`
	AppIDs         []int64        `json:"appIds"`
	All            bool           `json:"all"`
	DatabaseID     int64          `json:"databaseId"`
	RemoteHosts    []string       `json:"remoteHosts"`
	Enabled        bool           `json:"enabled"`
	UploadID       int64          `json:"uploadId"`
	DropArchive    bool           `json:"dropArchive"` // backup.upload: the local archive exists only to be uploaded
	MigrationID    int64          `json:"migrationId"`
	DestinationID  int64          `json:"destinationId"`
	Reserved       bool           `json:"reserved"`  // account.rename: the API reserved the new name for it
	RestoreAs      int64          `json:"restoreAs"` // migration.transfer: the administrator whose list this is
	Existing       bool           `json:"existing"`
	Rebuild        bool           `json:"rebuild"`
	Pieces         bool           `json:"pieces"`
	Exact          bool           `json:"exact"`
	DeploymentID   int64          `json:"deploymentId"`
	Challenge      string         `json:"challenge"`
	Version        string         `json:"version"`
	Handler        string         `json:"handler"`
	INI            map[string]any `json:"ini"`
	Extension      string         `json:"extension"`
	Enable         bool           `json:"enable"`
	Username       string         `json:"username"`
	HomeDir        string         `json:"homeDir"`
	Compressed     bool           `json:"compressed"`
	Email          string         `json:"email"`
	Certificate    string         `json:"certificate"`
	PrivateKey     string         `json:"privateKey"`
	PreviousStatus string         `json:"previousStatus"`
	AppID          int64          `json:"appId"`
	Title          string         `json:"title"`
	AdminUser      string         `json:"adminUser"`
	AdminPassword  string         `json:"adminPassword"`
	AdminEmail     string         `json:"adminEmail"`
	Domain         string         `json:"domain"`
	IPAddress      string         `json:"ipAddress"`
	PackageID      int64          `json:"packageId"`
	QuotaMB        *int64         `json:"quotaMb"`
	Sites          bool           `json:"sites"`
	Base           string         `json:"base"`
	Mode           string         `json:"mode"`
	Days           int            `json:"days"`
	Folder         string         `json:"folder"`
	ListID         int64          `json:"listId"`
	SourceAppID    int64          `json:"sourceAppId"`
	Core           bool           `json:"core"`
	Plugins        bool           `json:"plugins"`
	Themes         bool           `json:"themes"`
	Kind           string         `json:"kind"`
	Name           string         `json:"name"`
	Action         string         `json:"action"`
	MoveID         int64          `json:"moveId"`
	TransferID     int64          `json:"transferId"`
}

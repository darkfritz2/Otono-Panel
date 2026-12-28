// The list of operations the agent accepts: one case per operation, nothing else runs.

package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"otonopanel/v3/internal/agent"
)

// dispatch runs the handler for req.Op. An operation that is not listed here is refused.
// Some operations that change server-wide files take serverToolMu, so they do not overlap
// with a package install or with each other.
func dispatch(req request) (map[string]any, error) {
	// Progress of a running job (jobs.go): no lock, so it answers while the job's call runs.
	if req.Op == "job.progress" {
		return jobProgressOp(req.Payload)
	}
	j := jobOf(req.Payload) // a job's call: its progress log exists from here on
	if agent.LongOp(req.Op) && req.Payload != nil {
		clock := newCopyClock()
		req.Payload[copyClockKey] = clock
		if j != nil {
			j.setClock(clock)
			defer j.dropClock(clock)
		}
	}
	if mariadbUpgradeBlocks[req.Op] && mariadbUpgrading() {
		return nil, errors.New("MariaDB is being upgraded: try again when that is over")
	}
	// These operations write web server config: they wait while a stack switch holds the write lock.
	if webStackOps[req.Op] {
		webStackMu.RLock()
		defer webStackMu.RUnlock()
	}
	endDBOp, err := beginDBOp(req.Op, req.Payload)
	if err != nil {
		return nil, err
	}
	defer endDBOp()
	if err := offsiteOnly(req.Op, req.Payload); err != nil {
		return nil, err
	}
	switch req.Op {
	case "node.enroll":
		return nodeEnroll(req.Payload)
	case "node.sign":
		return nodeSign(req.Payload)
	case "node.csr": // tls.go
		return nodeCSR()
	case "node.cert":
		return nodeCert(req.Payload)
	case "node.forget":
		return nodeForget(req.Payload)
	case "auth.events":
		return authEvents(req.Payload)
	case "directory.privacy":
		return directoryPrivacy(req.Payload)
	case "leech.scan":
		return leechScan(req.Payload)
	case "leech.reenable":
		return leechReenable(req.Payload)
	case "ip.blocker":
		return ipBlocker(req.Payload)
	case "web.stats":
		return withIOPriority(str(req.Payload, "ioPriority"), func() (map[string]any, error) { return webStats(req.Payload) })
	case "system.services":
		return serviceList()
	case "system.service":
		return serviceAction(req.Payload)
	case "db.status":
		return dbStatus()
	case "db.service":
		return dbService(req.Payload)
	case "system.processes":
		return processList(req.Payload)
	case "system.kill":
		return processKill(req.Payload)
	case "network.info":
		return networkInfo()
	case "account.shell":
		return accountShell(req.Payload)
	case "webmail.install":
		return webmailInstall(req.Payload)
	case "server.hosting": // server_hosting.go
		return serverHosting(req.Payload)
	case "network.hostname":
		return networkHostname(req.Payload)
	case "network.resolvers":
		return networkResolvers(req.Payload)
	case "network.nameservers":
		return networkNameservers(req.Payload)
	case "network.move":
		return networkMove(req.Payload)
	case "security.advisor":
		return securityAdvisor(req.Payload)
	case "mariadb.tuning":
		return mariadbTuning(req.Payload)
	case "waf.crs":
		return wafCRS(req.Payload)
	case "waf.hits": // waf_rules.go
		return wafHits(req.Payload)
	case "waf.rule":
		serverToolMu.Lock()
		defer serverToolMu.Unlock() // writes a site's config, as site.apply does
		return wafRuleSwitch(req.Payload)
	case "waf.rules": // waf_rules_list.go
		return wafRulesList(req.Payload)
	case "waf.own":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return wafOwnRule(req.Payload)
	case "software.packages":
		return softwarePackages(req.Payload)
	case "dns.cluster.apply":
		return dnsClusterApply(req.Payload)
	case "dns.cluster.follow": // dns_follow.go
		return dnsClusterFollow(req.Payload)
	case "dns.cluster.info":
		return dnsClusterInfo(req.Payload)
	case "dns.public":
		return dnsPublic(req.Payload)
	case "dns.cluster.test":
		return dnsClusterTest(req.Payload)
	case "app.deploy":
		return appDeploy(req.Payload)
	case "app.control":
		return appControl(req.Payload)
	case "container.engine":
		return containerEngine(req.Payload)
	case "container.deploy":
		return containerDeploy(req.Payload)
	case "container.control":
		return containerControl(req.Payload)
	case "wordpress.manage":
		return wordpressManage(req.Payload)
	case "wordpress.push": // wordpress_push.go
		return wordpressPush(req.Payload)
	case "wordpress.site":
		return wordpressSite(req.Payload)
	case "wordpress.scan":
		return wordpressScan(req.Payload)
	case "wordpress.cli":
		return wordpressCLI(req.Payload)
	case "catalog.install":
		return catalogInstall(req.Payload)
	case "software.modules":
		return softwareModules(req.Payload)
	case "wordpress.install":
		return wordpressInstall(req.Payload)
	case "terminal.exec":
		return terminalExec(req.Payload)
	case "terminal.root":
		return terminalRoot(req.Payload)
	case "root-terminal.status", "root-terminal.enable", "root-terminal.disable":
		return rootTerminalOp(req.Op, req.Payload)
	case "malware.scan": // malware_scan.go, docs/MALWARE.md
		return malwareScan(req.Payload)
	case "malware.file":
		return malwareFile(req.Payload)
	case "malware.view": // malware_view.go
		return malwareView(req.Payload)
	case "malware.wpinfo":
		return malwareWPInfo(req.Payload)
	case "malware.signatures": // malware_signatures.go
		return malwareSignatures(req.Payload)
	case "malware.clamav": // clam_split.go
		return malwareClamAV()
	case "malware.clamav.install":
		return installMalwareClamAV()
	case "malware.watch":
		return malwareWatch(req.Payload)
	case "imunify.status": // imunify.go, docs/IMUNIFY.md
		return imunifyStatus(req.Payload)
	case "imunify.setup":
		return imunifySetup(req.Payload)
	case "imunify.sync":
		return imunifySync(req.Payload)
	case "imunify.login":
		return imunifyLogin(req.Payload)
	case "imunify.register":
		return imunifyRegister(req.Payload)
	case "mail.queue":
		return mailQueue(req.Payload)
	case "mail.tracking":
		return mailTracking(req.Payload)
	case "git.deploy":
		return gitDeploy(req.Payload)
	case "cron.list":
		return cronList(req.Payload)
	case "cron.add":
		return cronAdd(req.Payload)
	case "cron.delete":
		return cronDelete(req.Payload)
	case "node.ping":
		return map[string]any{"agent": "otono-agent-v3", "time": time.Now().UTC().Format(time.RFC3339)}, nil
	case "system.info":
		host, _ := os.Hostname()
		return map[string]any{"hostname": host, "os": "AlmaLinux", "agent": "otono-agent-v3"}, nil
	case "account.provision":
		serverToolMu.Lock()
		defer serverToolMu.Unlock() // it applies the first site, as site.apply does
		return accountProvision(req.Payload)
	case "account.create":
		return accountCreate(req.Payload)
	case "account.move":
		return accountMove(req.Payload)
	case "account.convert.copy": // Convert Addon Domain to Account (account_convert.go)
		return accountConvertCopy(req.Payload)
	case "account.convert.mail":
		return accountConvertMail(req.Payload)
	case "account.convert.verify": // account_convert_check.go
		return accountConvertVerify(req.Payload)
	case "account.convert.mailsync":
		return accountConvertMailSync(req.Payload)
	case "account.convert.venv":
		return accountConvertVenv(req.Payload)
	case "account.convert.dbcheck":
		return accountConvertDBCheck(req.Payload)
	case "account.convert.release":
		serverToolMu.Lock()
		defer serverToolMu.Unlock() // drops PHP pools, as site.remove does
		return accountConvertRelease(req.Payload)
	case "account.rename": // account_rename.go
		serverToolMu.Lock()
		defer serverToolMu.Unlock() // drops PHP pools, as site.remove does
		return accountRename(req.Payload)
	case "account.domain":
		return accountDomain(req.Payload)
	case "account.move.status":
		return accountMoveStatus(req.Payload)
	case "account.move.cleanup":
		return accountMoveCleanup(req.Payload)
	case "server.skeleton":
		return skeletonOp(req.Payload)
	case "panel.update":
		return panelUpdate(req.Payload)
	case "node.update":
		return nodeUpdate(req.Payload)
	case "panel.update.status":
		return panelUpdateStatus(req.Payload)
	case "panel.backup":
		return panelBackupNow(req.Payload)
	case "panel.restore": // panel_restore.go
		return panelRestoreOp(req.Payload)
	case "backup.sshkey":
		return backupSSHKey(req.Payload)
	case "panel.backup.key": // backup_seal.go
		return panelBackupKey(req.Payload)
	case "panel.backup.pack":
		return panelBackupPack(req.Payload)
	case "drift.facts":
		return driftFacts(req.Payload)
	case "panel.backups":
		return panelBackupList(req.Payload)
	case "server.time":
		return timeStatus(req.Payload)
	case "server.time.set":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return timeSet(req.Payload)
	case "network.ptr":
		return ptrCheck(req.Payload)
	case "watchdog":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return watchdogOp(req.Payload)
	case "config.file":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return configFile(req.Payload)
	case "config.postfix":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return postfixSettings(req.Payload)
	case "php.fpm.global":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return fpmGlobal(req.Payload)
	case "account.suspend":
		return accountState(req.Payload, false)
	case "account.dblock":
		return databaseLock(req.Payload)
	case "account.unsuspend":
		return accountState(req.Payload, true)
	// The second name for a terminate that keeps the home: an agent too old to know keepHome
	// refuses it instead of deleting the home.
	case "account.terminate", "account.terminate.keephome":
		return accountTerminate(req.Payload)
	case "account.limits":
		return accountLimits(req.Payload)
	case "account.resources":
		return accountResources(req.Payload)
	case "account.usage":
		return accountUsage(req.Payload)
	case "security.center":
		return securityCenterStatus(req.Payload)
	case "security.forkbomb":
		return securityForkBomb(req.Payload)
	case "security.compilers":
		serverToolMu.Lock()
		defer serverToolMu.Unlock() // chgrp/chmod of package files
		return securityCompilers(req.Payload)
	case "security.smtp":
		return securitySMTP(req.Payload)
	case "security.hostaccess":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return securityHostAccess(req.Payload)
	case "security.isolation":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return securityIsolation(req.Payload)
	case "security.prockill":
		return securityProcessKill(req.Payload)
	case "detect.processes": // site-compromise detections (detect_*.go, docs/DETECTIONS.md)
		return detectProcesses(req.Payload)
	case "detect.kill":
		return detectKill(req.Payload)
	case "detect.mail":
		return detectMail(req.Payload)
	case "detect.weblog":
		return detectWeblog(req.Payload)
	case "detect.files":
		return detectFiles(req.Payload)
	case "detect.wpverify":
		return detectWPVerify(req.Payload)
	case "detect.wphash":
		return detectWPHash(req.Payload)
	case "detect.quarantine":
		return detectQuarantine(req.Payload)
	case "detect.db":
		return detectDB(req.Payload)
	case "detect.wpadmin":
		return detectWPAdmin(req.Payload)
	case "detect.cloak":
		return detectCloak(req.Payload)
	case "detect.mailhold":
		return detectMailHold(req.Payload)
	case "phptrace.set": // writes a pool: waits while a stack switch runs
		webStackMu.RLock()
		defer webStackMu.RUnlock()
		return phptraceSet(req.Payload)
	case "phptrace.collect":
		webStackMu.RLock()
		defer webStackMu.RUnlock()
		return phptraceCollect(req.Payload)
	case "phptrace.sweep": // no input; stops traces nobody collects
		webStackMu.RLock()
		defer webStackMu.RUnlock()
		return phptraceSweep(req.Payload)
	case "phptrace.install":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return phptraceInstall(req.Payload)
	case "phptrace.status":
		return phptraceStatus(req.Payload)
	case "monitor.check":
		return monitorCheck(req.Payload)
	case "monitor.action":
		return monitorAction(req.Payload)
	case "account.ip":
		return accountIP(req.Payload)
	case "web.pages":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return webPages(req.Payload)
	case "site.remove":
		domain := strings.ToLower(str(req.Payload, "domain"))
		if !domainRE.MatchString(domain) {
			return nil, errors.New("invalid domain")
		}
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		cleanupSite(domain, str(req.Payload, "account"))
		return map[string]any{"domain": domain, "removed": true}, nil
	case "site.apply":
		serverToolMu.Lock()
		defer serverToolMu.Unlock() // not during a package or stack change
		return siteApply(req.Payload)
	case "site.apply.many": // ols_batch.go
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return siteApplyMany(req.Payload)
	case "database.create":
		return databaseCreate(req.Payload)
	case "database.user.delete":
		return databaseUserDelete(req.Payload)
	case "database.delete":
		return databaseDelete(req.Payload)
	case "database.password":
		return databasePassword(req.Payload)
	case "database.remote":
		return databaseRemote(req.Payload)
	case "database.stats":
		return databaseStats(req.Payload)
	case "database.users":
		return databaseUsers(req.Payload)
	case "database.user":
		return databaseUser(req.Payload)
	case "database.rename":
		return databaseRename(req.Payload)
	case "database.move": // db_move.go
		return databaseMove(req.Payload)
	case "database.move.check":
		return databaseMoveCheck(req.Payload)
	case "database.move.clean":
		return databaseMoveClean(req.Payload)
	case "database.repair":
		return databaseRepair(req.Payload)
	case "server.logs": // server_logs.go
		return readServerLogs(req.Payload)
	case "database.queries": // db_queries.go
		return databaseQueries(req.Payload)
	case "database.query.stop":
		return databaseQueryStop(req.Payload)
	case "mariadb.upgrade.info": // mariadb_upgrade.go
		return mariadbUpgradeInfo(req.Payload)
	case "mariadb.upgrade":
		return mariadbUpgradeStart(req.Payload)
	case "mariadb.upgrade.clean":
		return mariadbUpgradeClean()
	case "dbserver.test":
		return dbServerTest(req.Payload)
	case "dbserver.sync":
		return dbServerSync(req.Payload)
	case "database.remote-service":
		return databaseRemoteService(req.Payload)
	case "mail.import":
		return mailImport(req.Payload)
	case "mail.dmarc":
		return dmarcOp(req.Payload)
	case "logs.prune":
		return logsPrune(req.Payload)
	case "mail.home.move":
		return mailHomeMove(req.Payload)
	case "backup.create":
		return withIOPriority(str(req.Payload, "ioPriority"), func() (map[string]any, error) {
			return backupSnapshot(req.Payload)
		})
	case "backup.home":
		return withIOPriority(str(req.Payload, "ioPriority"), func() (map[string]any, error) { return backupHome(req.Payload) })
	case "backup.home.restore":
		return withIOPriority(str(req.Payload, "ioPriority"), func() (map[string]any, error) { return backupHomeRestore(req.Payload) })
	case "backup.account.restore":
		return withIOPriority(str(req.Payload, "ioPriority"), func() (map[string]any, error) { return backupAccountRestore(req.Payload) })
	case "backup.restore":
		if path := str(req.Payload, "path"); strings.HasPrefix(path, "/var/backups/otono/snapshots/") {
			return withoutQuota(req.Payload, func() (map[string]any, error) { return backupSnapshotRestore(req.Payload) })
		}
		return withoutQuota(req.Payload, func() (map[string]any, error) { return backupRestore(req.Payload) })
	case "backup.browse":
		return backupBrowse(req.Payload)
	case "backup.adopt":
		return backupAdopt(req.Payload)
	case "backup.panel":
		return backupPanel(req.Payload)
	case "backup.partial":
		return backupPartial(req.Payload)
	case "backup.engine":
		return backupEngine(req.Payload)
	case "backup.read":
		return backupRead(req.Payload)
	case "backup.remove":
		return backupRemove(req.Payload)
	case "backup.prune":
		return backupPrune(req.Payload)
	case "backup.archive":
		return backupArchive(req.Payload)
	case "file.list":
		return fileList(req.Payload)
	case "file.read":
		return fileRead(req.Payload)
	case "file.write":
		return fileWrite(req.Payload)
	case "file.upload.chunk":
		return fileUploadChunk(req.Payload)
	case "file.download.chunk":
		return fileDownloadChunk(req.Payload)
	case "file.mkdir":
		return fileMkdir(req.Payload)
	case "file.delete":
		return fileDelete(req.Payload)
	case "file.rename":
		return fileRename(req.Payload)
	case "file.copy":
		return fileCopy(req.Payload)
	case "file.chmod":
		return fileChmod(req.Payload)
	case "file.archive":
		return fileArchive(req.Payload)
	case "file.images":
		return fileImages(req.Payload)
	case "file.extract":
		return fileExtract(req.Payload)
	case "account.measure":
		return accountMeasure(req.Payload)
	case "metrics.snapshot":
		return metricsSnapshot(req.Payload)
	case "mail.autoconfig":
		return mailAutoconfig(req.Payload)
	case "mail.tls": // status only: the certificates are chosen by name (mail_tls.go)
		return mailTLSStatus()
	case "mail.dkim":
		return mailDKIM(req.Payload)
	case "mail.dkim.export": // transfer.go
		return mailDKIMExport(req.Payload)
	case "mail.dkim.import":
		return mailDKIMImport(req.Payload)
	case "account.transfer.check": // transfer.go
		return accountTransferCheck(req.Payload)
	case "mail.spool.pack":
		return mailSpoolPack(req.Payload)
	case "mail.spool.unpack":
		return mailSpoolUnpack(req.Payload)
	case "mail.spool.drop":
		return mailSpoolDrop(req.Payload)
	case "acme.dns.prepare":
		return acmeDNSPrepare(req.Payload)
	case "mail.mailbox.delete":
		return mailMailboxDelete(req.Payload)
	case "mail.mailbox.quota":
		return mailMailboxQuota(req.Payload)
	case "os.updates": // os_updates.go
		return osUpdates()
	case "os.update":
		return osUpdate(req.Payload)
	case "os.reboot":
		return osReboot(req.Payload)
	case "migration.accounts": // migration_whm.go
		return migrationAccounts(req.Payload)
	case "migration.archives":
		return migrationArchives(req.Payload)
	case "migration.inspect":
		return migrationInspect(req.Payload)
	case "migration.upload.chunk":
		return migrationUploadChunk(req.Payload)
	case "migration.restore":
		return withoutQuota(req.Payload, func() (map[string]any, error) { return migrationRestore(req.Payload) })
	case "migration.transfer":
		return migrationTransfer(req.Payload)
	case "firewall.status":
		return firewallStatus(req.Payload)
	case "firewall.port":
		return firewallPort(req.Payload)
	case "firewall.ip":
		return firewallIP(req.Payload)
	case "firewall.reload":
		return firewallReload(req.Payload)
	case "account.isolation":
		return isolationApply(req.Payload)
	case "account.isolation.disable":
		return isolationDisable(req.Payload)
	case "backup.destination":
		return backupDestination(req.Payload)
	case "dns.apply":
		return dnsApply(req.Payload)
	case "dns.remove": // reverse zones and zones kept after a terminate; others go with their account
		domain := strings.ToLower(str(req.Payload, "domain"))
		if !domainRE.MatchString(domain) {
			return nil, errors.New("invalid zone")
		}
		cleanupDNS(domain)
		return map[string]any{"removed": domain}, nil
	case "dns.handover":
		return dnsHandover(req.Payload)
	case "ssl.hostname":
		return sslHostname(req.Payload)
	case "ssl.selfsigned":
		return sslSelfSigned(req.Payload)
	case "ssl.info":
		return sslInfo(req.Payload)
	case "ssl.csr.create": // csr.go
		return csrCreate(req.Payload)
	case "ssl.csr.delete":
		return csrDelete(req.Payload)
	case "ssl.acme.check": // acme_authority.go
		return acmeCheck(req.Payload)
	case "ssl.issue", "ssl.install":
		issue := sslInstall
		if req.Op == "ssl.issue" {
			issue = sslIssue
		}
		result, err := issue(req.Payload)
		if err == nil {
			go func() {
				if err := mailTLSSync(); err != nil {
					log.Printf("mail tls: %v", err)
				}
			}()
		} // a new or renewed certificate may be for mail
		return result, err
	case "pma.sso":
		return pmaSSO(req.Payload)
	case "pma.sso.end":
		return pmaSSOEnd(req.Payload)
	case "ftp.create":
		return ftpCreate(req.Payload)
	case "ftp.delete":
		return ftpDelete(req.Payload)
	case "ftp.settings":
		return ftpSettings(req.Payload)
	case "mail.domain":
		return mailDomain(req.Payload)
	case "mail.owners":
		return mailOwnersSet(req.Payload)
	case "mail.senderips":
		return mailSenderIPs(req.Payload)
	case "mail.mailbox":
		return mailMailbox(req.Payload)
	case "radicale.sync":
		return radicaleSync(req.Payload)
	case "mail.sso":
		return mailSSO(req.Payload)
	case "mail.forwarder":
		return mailForwarder(req.Payload)
	case "mail.sieve":
		return mailSieve(req.Payload)
	case "mail.smtpchecks":
		return mailSMTPChecks(req.Payload)
	case "mail.security":
		return mailSecurity(req.Payload)
	case "mail.scanners":
		return mailScanners(req.Payload)
	case "mail.mailscanner":
		return mailScannerOp(req.Payload)
	case "mail.scan":
		return mailScan(req.Payload)
	case "web.stack":
		return webStack(req.Payload)
	case "lsws":
		return lswsOp(req.Payload)
	case "mail.filter":
		return mailFilter(req.Payload)
	case "mail.outhold":
		return mailOuthold(req.Payload)
	case "mail.relay":
		return mailRelay(req.Payload)
	case "logs.retention":
		return logsRetention(req.Payload)
	case "geoip.update":
		return geoipUpdate(req.Payload)
	case "php.configure":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return phpConfigure(req.Payload)
	case "php.extension":
		serverToolMu.Lock()
		defer serverToolMu.Unlock()
		return phpExtension(req.Payload)
	case "php.stack":
		return phpStack(req.Payload)
	case "php.userini":
		return phpUserINI(req.Payload)
	case "account.diskusage":
		return accountDiskUsage(req.Payload)
	case "account.inodes":
		return accountInodes(req.Payload)
	case "php.site":
		return phpSite(req.Payload)
	case "site.htaccess":
		return siteHtaccess(req.Payload)
	case "ssh.keys":
		return sshKeys(req.Payload)
	case "mail.catchall":
		return mailCatchall(req.Payload)
	case "mail.domain.delete":
		return mailDomainDelete(req.Payload)
	case "site.log":
		return siteLog(req.Payload)
	case "nginx.settings":
		return nginxSettingsOp(req.Payload)
	case "nginx.cache.purge":
		return nginxCachePurge(req.Payload)
	case "lscache": // lscache.go, docs/LITESPEED.md
		return lscacheOp(req.Payload)
	case "redis.account": // redis_account.go, docs/REDIS.md
		return redisAccount(req.Payload)
	case "redis.php": // redis_account.go
		serverToolMu.Lock()
		defer serverToolMu.Unlock() // installs packages, as php.stack does
		return redisPHP(req.Payload)
	case "redis.server":
		return redisServerOp(req.Payload)
	case "csf":
		return csfOp(req.Payload)
	case "csf.ui":
		return csfUI(req.Payload)
	case "csf.ui.asset":
		return csfUIAsset(req.Payload)
	case "fail2ban":
		return fail2banOp(req.Payload)
	case "lsadmin":
		return lsadminOp(req.Payload)
	case "webdisk.sync":
		return webdiskSync(req.Payload)
	case "site.rawlogs":
		return siteRawLogs(req.Payload)
	case "site.rawlog.chunk":
		return siteRawLogChunk(req.Payload)
	case "gpg.keys":
		return gpgKeys(req.Payload)
	case "gpg.import":
		return gpgImport(req.Payload)
	case "gpg.generate":
		return gpgGenerate(req.Payload)
	case "gpg.export":
		return gpgExport(req.Payload)
	case "gpg.delete":
		return gpgDelete(req.Payload)
	case "mail.list":
		return mailListOp(req.Payload)
	case "mail.routing":
		return mailRouting(req.Payload)
	case "mail.cleanup":
		return mailCleanup(req.Payload)
	// Domain forward, archive, country filter, permission repair, shared calendars (docs/EMAIL_TOOLS.md).
	case "mail.domainforward":
		return mailDomainForward(req.Payload)
	case "mail.country":
		return mailCountry(req.Payload)
	case "calendar.share":
		return calendarShare(req.Payload)
	case "mail.repair":
		return mailRepair(req.Payload)
	case "mail.archive":
		return mailArchiveOp(req.Payload)
	default:
		return nil, fmt.Errorf("operation %q is not allowed", req.Op)
	}
}

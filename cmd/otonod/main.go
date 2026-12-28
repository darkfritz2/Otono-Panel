// otonod is the control plane. It opens the database, starts the job worker and the
// schedulers, and serves the administrator panel (2087), the account panel (2083)
// and the LiteSpeed WebAdmin gate (2089).
package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sync/atomic"
	"syscall"
	"time"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/api"
	"otonopanel/v3/internal/autossl"
	"otonopanel/v3/internal/backupssched"
	"otonopanel/v3/internal/config"
	"otonopanel/v3/internal/detectsched"
	"otonopanel/v3/internal/metricssched"
	"otonopanel/v3/internal/monitorsched"
	"otonopanel/v3/internal/security"
	"otonopanel/v3/internal/securitysched"
	"otonopanel/v3/internal/store"
	"otonopanel/v3/internal/updatesched"
	"otonopanel/v3/internal/webhooks"
	"otonopanel/v3/internal/worker"
)

func main() {
	// Password checks allocate 64 MiB each and Go gives freed memory back late: without a limit
	// a burst of sign-ins left the process at 400-500 MB. GOMEMLIMIT in the environment wins.
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(256 << 20)
	}
	if len(os.Args) > 1 && os.Args[1] == "api" { // `otono api ...` (cli.go)
		os.Exit(runCLI(os.Args[2:]))
	}
	if len(os.Args) == 3 && os.Args[1] == "reseal-destinations" { // destinations.go
		os.Exit(runResealDestinations(os.Args[2]))
	}
	// Anything else must not go on as a second control plane next to the running one. "otono" is the
	// name for the command line (a link to this program), the service is "otonod".
	if len(os.Args) > 1 || filepath.Base(os.Args[0]) == "otono" {
		fmt.Fprintln(os.Stderr, "usage: otono api [-X METHOD] [-user NAME] PATH [JSON | -]\n"+
			"systemd starts the panel itself, without arguments: systemctl status otonod")
		os.Exit(2)
	}
	log.SetFlags(log.LstdFlags | log.LUTC)
	cfg := config.Load()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	// The ports open first, on the recovery console (api/recovery.go): the panel stays
	// reachable while MariaDB does not answer, and switches to the normal handler once it does.
	// Recovery sign-in opens 2FA secrets, so the key is loaded before the database.
	_ = security.LoadTOTPKey(security.TOTPKeyFile)
	rec := api.NewRecovery(cfg)
	// atomic.Value needs one concrete type: the recovery console and the panel differ.
	type box struct{ h http.Handler }
	var current atomic.Value
	current.Store(box{rec})
	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { current.Load().(box).h.ServeHTTP(w, r) })
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           root,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	// HTTPS unless OTONO_TLS=0 (a TLS-terminating proxy in front). Without a certificate the
	// panel cannot start safely, so a TLS error is fatal rather than a fall back to plain HTTP.
	serve := func(s *http.Server) error { return s.ListenAndServe() }
	if cfg.TLS {
		tlsConf, err := api.PanelTLS(cfg.TLSCert, cfg.TLSKey)
		if err != nil {
			log.Fatalf("panel TLS: %v", err)
		}
		srv.TLSConfig = tlsConf
		// Plain http:// on the panel ports is redirected to https:// (api/https_redirect.go).
		serve = func(s *http.Server) error {
			ln, err := net.Listen("tcp", s.Addr)
			if err != nil {
				return err
			}
			return s.ServeTLS(api.HTTPSRedirectListener(ln), "", "")
		}
	}
	go func() {
		log.Printf("otonod listening on %s (tls=%v)", cfg.Addr, cfg.TLS)
		if err := serve(srv); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()
	// The account panel port: the same handler, its own session cookie (api/sso.go).
	var userSrv *http.Server
	if cfg.UserAddr != "" {
		userSrv = &http.Server{Addr: cfg.UserAddr, Handler: srv.Handler, TLSConfig: srv.TLSConfig, ReadHeaderTimeout: srv.ReadHeaderTimeout, ReadTimeout: srv.ReadTimeout, WriteTimeout: srv.WriteTimeout, IdleTimeout: srv.IdleTimeout}
		go func() {
			log.Printf("otonod account panel listening on %s", cfg.UserAddr)
			if err := serve(userSrv); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("account panel listen: %v", err) // the administrator panel keeps running
			}
		}()
	}
	shutdown := func(extra ...*http.Server) {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer shutdownCancel()
		for _, s := range append([]*http.Server{srv, userSrv}, extra...) {
			if s != nil {
				_ = s.Shutdown(shutdownCtx)
			}
		}
	}

	// The database: retried every 5 seconds, in recovery mode, until it answers.
	db, err := store.Open(cfg)
	for err != nil {
		rec.SetDown(err)
		select {
		case <-stop:
			shutdown()
			return
		case <-time.After(5 * time.Second):
		}
		db, err = store.Open(cfg)
	}
	defer db.Close()
	// TOTP secrets: encrypted with a key outside the database once the agent made it.
	// On a first start the agent may not have made the key yet: retried every minute.
	go func() {
		for logged := false; ; logged = true {
			err := security.LoadTOTPKey(security.TOTPKeyFile)
			if err == nil {
				break
			}
			if !logged {
				log.Printf("2FA secrets stay unencrypted until %s exists: %v", security.TOTPKeyFile, err)
			}
			time.Sleep(time.Minute)
		}
		if n, err := sealTOTPSecrets(db); err != nil {
			log.Printf("2FA secrets: %v", err)
		} else if n > 0 {
			log.Printf("2FA secrets: %d encrypted", n)
		}
		// Jobs queued before the key existed hold their secrets in clear until they run.
		if rows, err := db.DB.Query("SELECT id,payload FROM jobs WHERE status='queued'"); err == nil {
			type job struct {
				id  int64
				raw []byte
			}
			var jobs []job
			for rows.Next() {
				var j job
				if rows.Scan(&j.id, &j.raw) == nil {
					jobs = append(jobs, j)
				}
			}
			rows.Close()
			for _, j := range jobs {
				if sealed, changed := security.SealStoredJobPayload(j.raw); changed {
					// Only while it still waits: a job the worker took has opened its payload already.
					_, _ = db.DB.Exec("UPDATE jobs SET payload=? WHERE id=? AND status='queued'", sealed, j.id)
				}
			}
		}
		if n, err := sealDestinations(db.DB, security.SealDestination); err != nil {
			log.Printf("backup destination logins: %v", err)
		} else if n > 0 {
			log.Printf("backup destination logins: %d encrypted", n)
		}
		if n, err := sealNodeSecrets(db.DB); err != nil {
			log.Printf("keys and settings of the servers: %v", err)
		} else if n > 0 {
			log.Printf("keys and settings of the servers: %d encrypted", n)
		}
		if done, err := sealOIDCSecret(db.DB); err != nil {
			log.Printf("client secret of the external sign-in: %v", err)
		} else if done {
			log.Printf("client secret of the external sign-in: encrypted")
		}
		if err := db.ConvertACMEAuthority(); err != nil {
			log.Printf("ACME certificate authority: %v", err)
		}
	}()

	// Remote agents use the mTLS material stored with their node row. Without a full
	// set (CA, certificate, key) the client falls back to the files in
	// /etc/otono/agent-tls; a stored fingerprint is checked either way.
	agent.SetCredentialResolver(func(endpoint string) (agent.Credentials, error) {
		var ca, cert, key, fingerprint string
		err := db.DB.QueryRow("SELECT COALESCE(agent_ca,''),COALESCE(agent_client_cert,''),COALESCE(agent_client_key,''),COALESCE(cert_fingerprint,'') FROM nodes WHERE endpoint=?", endpoint).Scan(&ca, &cert, &key, &fingerprint)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return agent.Credentials{}, err
		}
		if key, err = security.OpenNodeKey(key); err != nil {
			return agent.Credentials{}, fmt.Errorf("the key for this node cannot be opened: %w", err)
		}
		return agent.Credentials{CACert: ca, ClientCert: cert, ClientKey: key, Fingerprint: fingerprint}, nil
	})

	agent.SetCallGuard(db.HeldBack)
	webhooks.AllowLocal = func() bool { return db.TweakBool("webhooks.allow_local") }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	queue := &worker.Worker{Store: db, Agent: agent.Client{}}
	autossl.Start(ctx, db.DB, 6*time.Hour)
	backupssched.Start(ctx, db.DB)
	metricssched.Start(ctx, db.DB)
	securitysched.Start(ctx, db.DB)
	detectsched.Start(ctx, db.DB)
	monitorsched.Start(ctx, db.DB)
	updatesched.Start(ctx, db.DB)
	webhooks.Start(ctx, db.DB)

	apiServer := api.New(db, cfg)
	queue.RestoreNew = apiServer.RestoreTransferred
	queue.FeaturesChanged = api.RedisSweepSoon
	queue.RestoreSettings, queue.RestoreZone = apiServer.RestoreSettings, apiServer.RestoreZone
	go apiServer.WatchNodes(ctx)
	queue.Start(ctx)
	current.Store(box{rec.Wrap(apiServer.Handler())})
	rec.SetDown(nil)
	go rec.Probe(ctx, cfg.DSN)
	// An account's Redis goes when its feature list loses the feature (docs/REDIS.md): the
	// panel's pages and the package job ask for this check after a change; the one after the
	// start and the hourly ones are a net for a change that was missed.
	go func() {
		wait := time.Minute
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			case <-api.RedisSweepAsked():
			}
			wait = time.Hour
			apiServer.RedisSweep()
		}
	}()
	// The recovery sign-in copy follows password, 2FA and role changes within a minute.
	go func() {
		for {
			if !rec.Down() {
				if err := api.WriteRecoveryAdmins(db.DB); err != nil {
					log.Printf("recovery sign-in copy: %v", err)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Minute):
			}
		}
	}()

	// The LiteSpeed WebAdmin gate (api/lsgate.go): TLS, its own origin.
	var gateSrv *http.Server
	if cfg.LSAdminAddr != "" {
		if tlsConf, err := api.LSGateTLS(); err != nil {
			log.Printf("WebAdmin gate off: %v", err)
		} else {
			gateSrv = &http.Server{Addr: cfg.LSAdminAddr, Handler: apiServer.LSGateHandler(), TLSConfig: tlsConf, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 90 * time.Second}
			go func() {
				log.Printf("otonod WebAdmin gate listening on %s", cfg.LSAdminAddr)
				if err := gateSrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Printf("WebAdmin gate listen: %v", err) // the panels keep running
				}
			}()
		}
	}
	// On SIGINT or SIGTERM the HTTP servers get 15 seconds to finish their requests.
	// The worker and the schedulers are not waited for.
	<-stop
	shutdown(gateSrv)
}

// nodeSecretColumns are the columns sealed with security.SealNodeKey. A value saved while the key file
// was missing is in clear, and sealNodeSecrets encrypts it once the key is there: a new column that
// holds such a secret goes into this list.
var nodeSecretColumns = []struct{ table, id, column string }{
	{"nodes", "id", "agent_client_key"},
	{"node_settings", "name", "payload"},
	{"node_setting_servers", "id", "payload"},
	{"backup_keys", "id", "backup_key"}, // opens a lost server's uploaded backups
	{"dns_zones", "id", "ddns_secret"},  // changes a zone's records
	{"webhooks", "id", "secret"},        // signs events as the panel
}

// sealNodeSecrets encrypts what was stored for other servers before the key existed: the panel's
// client keys, the kept settings and the backup keys.
func sealNodeSecrets(db *sql.DB) (int, error) {
	done := 0
	for _, t := range nodeSecretColumns {
		rows, err := db.Query("SELECT " + t.id + "," + t.column + " FROM " + t.table + " WHERE " + t.column + "<>'' AND " + t.column + " NOT LIKE 'enc:v1:%'")
		if err != nil {
			return done, err
		}
		plain := map[string]string{}
		for rows.Next() {
			var id, value string
			if err := rows.Scan(&id, &value); err != nil {
				rows.Close()
				return done, err
			}
			plain[id] = value
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return done, err
		}
		for id, value := range plain {
			sealed := security.SealNodeKey(value)
			if _, err := security.OpenNodeKey(sealed); err != nil || sealed == value {
				return done, errors.New("a value could not be encrypted")
			}
			// Only the value as read: one replaced meanwhile was sealed when it was stored.
			res, err := db.Exec("UPDATE "+t.table+" SET "+t.column+"=? WHERE "+t.id+"=? AND "+t.column+"=?", sealed, id, value)
			if err != nil {
				return done, err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				done++
			}
		}
	}
	return done, nil
}

// sealOIDCSecret encrypts the client secret of the external sign-in when it was saved without the key.
func sealOIDCSecret(db *sql.DB) (bool, error) {
	var secret string
	err := db.QueryRow("SELECT client_secret FROM oidc_settings WHERE id=1 AND client_secret<>'' AND client_secret NOT LIKE 'enc:v1:%'").Scan(&secret)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	sealed, err := security.SealTOTP(0, secret) // 0, as the settings page seals it (api/oidc.go)
	if err != nil || sealed == secret {
		return false, errors.New("the client secret could not be encrypted")
	}
	// Only the value as read: one saved meanwhile was sealed when it was stored.
	res, err := db.Exec("UPDATE oidc_settings SET client_secret=? WHERE id=1 AND client_secret=?", sealed, secret)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// sealTOTPSecrets encrypts the user_totp secrets still stored in plain text.
func sealTOTPSecrets(db *store.Store) (int, error) {
	rows, err := db.DB.Query("SELECT user_id,secret FROM user_totp WHERE secret<>'' AND secret NOT LIKE 'enc:v1:%'")
	if err != nil {
		return 0, err
	}
	type row struct {
		id     int64
		secret string
	}
	var list []row
	for rows.Next() {
		var r row
		if rows.Scan(&r.id, &r.secret) == nil {
			list = append(list, r)
		}
	}
	rows.Close()
	done := 0
	for _, r := range list {
		sealed, err := security.SealTOTP(r.id, r.secret)
		if err != nil {
			return done, err
		}
		// Only the row as read: a secret replaced meanwhile is left for the next start.
		if res, err := db.DB.Exec("UPDATE user_totp SET secret=? WHERE user_id=? AND secret=?", sealed, r.id, r.secret); err == nil {
			if n, _ := res.RowsAffected(); n > 0 {
				done++
			}
		}
	}
	return done, nil
}

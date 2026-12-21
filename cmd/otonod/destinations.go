package main

// The logins of the backup destinations are sealed in the database (security/sealed.go): the ones
// from before that at the panel's start, and after a panel restore the ones the new server added,
// which are sealed with that server's key (deploy/panel-restore.sh).

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"

	"otonopanel/v3/internal/security"
)

type destinationRow struct {
	id                 int64
	name, kind, config string
	enabled            bool
	secret             []byte
}

func readDestinations(db *sql.DB) ([]destinationRow, error) {
	rows, err := db.Query("SELECT id,name,type,config,enabled,secret FROM backup_destinations ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []destinationRow
	for rows.Next() {
		var d destinationRow
		if err := rows.Scan(&d.id, &d.name, &d.kind, &d.config, &d.enabled, &d.secret); err != nil {
			return nil, err
		}
		list = append(list, d)
	}
	return list, rows.Err()
}

// sealDestinations passes every destination's stored secret through seal and saves what changed. One
// that fails is left as it is and named in the error; the others are still done.
func sealDestinations(db *sql.DB, seal func([]byte) ([]byte, error)) (int, error) {
	list, err := readDestinations(db)
	if err != nil {
		return 0, err
	}
	done := 0
	var problems []error
	for _, d := range list {
		sealed, err := seal(d.secret)
		if err == nil && !bytes.Equal(sealed, d.secret) {
			// Only the value as read: one replaced meanwhile was sealed when it was saved.
			if _, err = db.Exec("UPDATE backup_destinations SET secret=? WHERE id=? AND secret=?", sealed, d.id, d.secret); err == nil {
				done++
			}
		}
		if err != nil {
			problems = append(problems, fmt.Errorf("backup destination %s: %w", d.name, err))
		}
	}
	return done, errors.Join(problems...)
}

// dropDoubleDestinations removes the "(added here)" copies panel-restore.sh made of a destination the
// restored panel has too. SQL cannot see that: a sealed login differs each time.
func dropDoubleDestinations(db *sql.DB) error {
	list, err := readDestinations(db)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, d := range list { // the restored ones have the lower ids
		secret, err := security.OpenDestination(d.secret)
		if err != nil {
			continue
		}
		key := fmt.Sprint(d.kind, "\n", d.config, "\n", secret)
		if seen[key] && !d.enabled && strings.HasSuffix(d.name, " (added here)") {
			if _, err := db.Exec("DELETE FROM backup_destinations WHERE id=?", d.id); err != nil {
				return err
			}
		}
		seen[key] = true
	}
	return nil
}

// runResealDestinations handles `otono reseal-destinations OLD-KEY-FILE` (deploy/panel-restore.sh).
func runResealDestinations(oldKey string) int {
	err := security.LoadTOTPKey(security.TOTPKeyFile)
	if err == nil {
		var db *sql.DB
		if db, err = sql.Open("mysql", readEnvFile(cliEnvFile)["OTONO_DB_DSN"]); err == nil {
			defer db.Close()
			_, err = sealDestinations(db, func(raw []byte) ([]byte, error) { return security.ResealDestination(raw, oldKey) })
			err = errors.Join(err, dropDoubleDestinations(db))
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "otono reseal-destinations:", err)
		return 1
	}
	return 0
}

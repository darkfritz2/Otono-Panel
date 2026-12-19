package store

// ACME certificate authorities: Let's Encrypt is id 0, others are rows of acme_authorities.

import (
	"database/sql"
	"errors"
	"fmt"

	"otonopanel/v3/internal/security"
)

// ACMEAuthority is where certbot asks for certificates; a zero value is Let's Encrypt.
type ACMEAuthority struct{ Directory, EABKid, EABHmac string }

// ACMEAuthority returns the authority with its opened EAB key, for the agent only.
func (s *Store) ACMEAuthority(id int64) (a ACMEAuthority, err error) {
	if id == 0 {
		return a, nil
	}
	if err = s.DB.QueryRow("SELECT directory,eab_kid,eab_hmac FROM acme_authorities WHERE id=?", id).Scan(&a.Directory, &a.EABKid, &a.EABHmac); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			err = errors.New("the certificate authority of this certificate cannot be used: it is no longer set up")
		}
		return a, err
	}
	if a.EABHmac, err = security.OpenTOTP(id, a.EABHmac); err != nil {
		err = fmt.Errorf("the certificate authority %s cannot be used: its HMAC key cannot be read, enter it again (%w)", a.Directory, err)
	}
	return a, err
}

// DefaultACMEAuthority is the authority of AutoSSL and of the server's own certificate.
func (s *Store) DefaultACMEAuthority() (a ACMEAuthority, err error) {
	var id int64
	// The columns of ssl_settings hold an authority saved before acme_authorities, until
	// ConvertACMEAuthority moved it.
	if err = s.DB.QueryRow("SELECT authority_id,acme_directory,eab_kid,eab_hmac FROM ssl_settings WHERE id=1").Scan(&id, &a.Directory, &a.EABKid, &a.EABHmac); err != nil || id == 0 {
		return a, err
	}
	return s.ACMEAuthority(id)
}

// ConvertACMEAuthority moves the one authority ssl_settings could hold, with its EAB key in plain
// text, to acme_authorities and seals the key. It runs at the start, once the sealing key is there.
func (s *Store) ConvertACMEAuthority() error {
	if !security.TOTPKeyLoaded() {
		return nil
	}
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var chosen int64
	var a ACMEAuthority
	if err := tx.QueryRow("SELECT authority_id,acme_directory,eab_kid,eab_hmac FROM ssl_settings WHERE id=1 FOR UPDATE").Scan(&chosen, &a.Directory, &a.EABKid, &a.EABHmac); err != nil {
		return err
	}
	if a.Directory == "" && a.EABHmac == "" {
		return nil
	}
	if a.Directory != "" && chosen == 0 {
		// The name is unique: a second run, after another authority took it, must not fail.
		res, err := tx.Exec("INSERT INTO acme_authorities(name,directory,eab_kid) SELECT CONCAT('Other ACME CA',IF(COUNT(*)=0,'',CONCAT(' ',COUNT(*)+1))),?,? FROM acme_authorities", a.Directory, a.EABKid)
		if err != nil {
			return err
		}
		if chosen, err = res.LastInsertId(); err != nil {
			return err
		}
		sealed, err := security.SealTOTP(chosen, a.EABHmac) // bound to the row, so after the insert
		if err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE acme_authorities SET eab_hmac=? WHERE id=?", sealed, chosen); err != nil {
			return err
		}
	}
	if _, err := tx.Exec("UPDATE ssl_settings SET authority_id=?,acme_directory='',eab_kid='',eab_hmac='' WHERE id=1", chosen); err != nil {
		return err
	}
	return tx.Commit()
}

package store

import (
	"database/sql"
	"errors"

	"otonopanel/v3/internal/webpages"
)

// WebPage returns the page of one kind that an owner saved (0: the administrator, else a
// reseller's id); ok is false when there is none.
func (s *Store) WebPage(owner int64, kind string) (p webpages.Page, ok bool, err error) {
	err = s.DB.QueryRow("SELECT content,contact FROM web_pages WHERE owner_id=? AND kind=?", owner, kind).Scan(&p.Content, &p.Contact)
	if errors.Is(err, sql.ErrNoRows) {
		return p, false, nil
	}
	return p, err == nil, err
}

// WebPageFor returns the page for the customers of a reseller (0: the administrator's own): the
// reseller's page, or else the administrator's.
func (s *Store) WebPageFor(reseller int64, kind string) (webpages.Page, bool, error) {
	p, ok, err := s.WebPage(reseller, kind)
	if err != nil || ok || reseller == 0 {
		return p, ok, err
	}
	return s.WebPage(0, kind)
}

// SaveWebPage stores a page; the caller has checked it (webpages.Validate).
func (s *Store) SaveWebPage(owner int64, kind string, p webpages.Page) error {
	_, err := s.DB.Exec("INSERT INTO web_pages(owner_id,kind,content,contact) VALUES (?,?,?,?) ON DUPLICATE KEY UPDATE content=VALUES(content),contact=VALUES(contact)",
		owner, kind, p.Content, p.Contact)
	return err
}

// DeleteWebPage goes back to the standard.
func (s *Store) DeleteWebPage(owner int64, kind string) error {
	_, err := s.DB.Exec("DELETE FROM web_pages WHERE owner_id=? AND kind=?", owner, kind)
	return err
}

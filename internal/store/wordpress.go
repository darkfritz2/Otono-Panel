package store

import (
	"strings"
)

// WebFolder is the document root of one domain of an account, for the WordPress manager.
type WebFolder struct {
	Domain     string
	Root       string // relative to the home, such as public_html
	PHPVersion string
	Engine     string
}

// WebFolders lists the account's own document roots below its home; an alias or a redirect has
// none of its own.
func (s *Store) WebFolders(accountID int64) ([]WebFolder, error) {
	rows, err := s.DB.Query(`SELECT s.domain,s.document_root,s.php_version,s.engine,a.home_dir FROM sites s JOIN accounts a ON a.id=s.account_id
		WHERE s.account_id=? AND s.site_type NOT IN ('alias','redirect') AND s.status NOT IN ('suspended','terminated') ORDER BY s.id`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	folders := []WebFolder{}
	for rows.Next() {
		var f WebFolder
		var home string
		if err := rows.Scan(&f.Domain, &f.Root, &f.PHPVersion, &f.Engine, &home); err != nil {
			return nil, err
		}
		if rel, ok := strings.CutPrefix(f.Root, home+"/"); ok {
			f.Root = strings.Trim(rel, "/")
			folders = append(folders, f)
		}
	}
	return folders, rows.Err()
}

// FolderOf is the folder that serves path (relative to the home): the deepest document root that
// holds it.
func FolderOf(folders []WebFolder, path string) (WebFolder, bool) {
	best, found := WebFolder{}, false
	for _, f := range folders {
		if (path == f.Root || strings.HasPrefix(path, f.Root+"/")) && (!found || len(f.Root) > len(best.Root)) {
			best, found = f, true
		}
	}
	return best, found
}

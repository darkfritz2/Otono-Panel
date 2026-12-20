package store

import (
	"encoding/json"
	"regexp"
	"strings"
)

// CatalogApp is one installable application: an official release archive (.tar.gz)
// pinned by SHA-256. The admin can replace the list (settings key apps.catalog).
type CatalogApp struct {
	Key       string `json:"key"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Strip     int    `json:"strip"`     // leading folders to drop when unpacking
	SetupPath string `json:"setupPath"` // the app's web installer, relative to its folder
	Database  bool   `json:"database"`
}

// DefaultCatalog: checksums computed on 2026-12-07 from the official downloads.
var DefaultCatalog = []CatalogApp{
	{Key: "joomla", Name: "Joomla", Version: "6.2.2", URL: "https://github.com/joomla/joomla-cms/releases/download/6.2.2/Joomla_6.2.2-Stable-Full_Package.tar.gz", SHA256: "b8987dfdef77427af23f5133670d847411f922fceefac24154a191905fb32283", Strip: 0, SetupPath: "installation/index.php", Database: true},
	{Key: "drupal", Name: "Drupal", Version: "11.4.14", URL: "https://ftp.drupal.org/files/projects/drupal-11.4.14.tar.gz", SHA256: "2cd724ca1e93acf05993398533ecd274f0b6b167824638874f3dc1c12732c773", Strip: 1, SetupPath: "core/install.php", Database: true},
	{Key: "matomo", Name: "Matomo", Version: "6.0.0", URL: "https://builds.matomo.org/matomo-6.0.0.tar.gz", SHA256: "9ac196f8ee12e261c251daf49dd1c64417197bbd18283280698a3fcca73541f0", Strip: 1, SetupPath: "", Database: true},
}

var (
	catalogKeyRE  = regexp.MustCompile(`^[a-z][a-z0-9]{1,19}$`) // app_services.runtime is VARCHAR(20)
	catalogSumRE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	catalogPathRE = regexp.MustCompile(`^[A-Za-z0-9._/-]{0,100}$`)
)

// ValidCatalogApp returns a problem with an entry, or "".
func ValidCatalogApp(app CatalogApp) string {
	switch {
	case !catalogKeyRE.MatchString(app.Key) || app.Key == "wordpress" || app.Key == "container" || app.Key == "node" || app.Key == "python" || app.Key == "ruby":
		return "key: 2 to 20 lowercase letters and digits, not a runtime name"
	case app.Name == "" || len(app.Name) > 60 || len(app.Version) > 30:
		return "name and version are required"
	case !strings.HasPrefix(app.URL, "https://") || strings.ContainsAny(app.URL, " \r\n\"'") || len(app.URL) > 500:
		return "the download address must be https"
	case !catalogSumRE.MatchString(app.SHA256):
		return "sha256 must be 64 lowercase hex digits"
	case app.Strip < 0 || app.Strip > 3:
		return "strip must be 0 to 3"
	case !catalogPathRE.MatchString(app.SetupPath) || strings.Contains(app.SetupPath, ".."):
		return "invalid setup path"
	}
	return ""
}

// AppCatalog returns the admin's catalog, or the default one.
func (s *Store) AppCatalog() []CatalogApp {
	value := s.Setting("apps.catalog", nil)
	if value == nil {
		return DefaultCatalog
	}
	raw, _ := json.Marshal(value)
	apps := []CatalogApp{}
	if json.Unmarshal(raw, &apps) != nil {
		return DefaultCatalog
	}
	valid := []CatalogApp{}
	for _, app := range apps {
		if ValidCatalogApp(app) == "" {
			valid = append(valid, app)
		}
	}
	return valid
}

// CatalogEntry finds one app by key.
func (s *Store) CatalogEntry(key string) (CatalogApp, bool) {
	for _, app := range s.AppCatalog() {
		if app.Key == key {
			return app, true
		}
	}
	return CatalogApp{}, false
}

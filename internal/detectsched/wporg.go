package detectsched

// Official WordPress checksums: core from api.wordpress.org, plugins from
// downloads.wordpress.org. TLS is verified, redirects may only stay on the same host, an
// answer is at most 16 MB, and results (also "not found") are cached for a day; errSoon for an hour.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	wpVersionRE = regexp.MustCompile(`^[0-9][0-9a-z.\-]{0,20}$`)
	wpLocaleRE  = regexp.MustCompile(`^[a-zA-Z]{2,3}(_[A-Za-z0-9]{2,8}){0,2}$`)
	wpSlugRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,99}$`)
	phpFileRE   = regexp.MustCompile(`(?i)\.(php\d?|phtml|pht|phar)$`)

	wpClient = &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host {
				return errors.New("redirect refused")
			}
			return nil
		},
	}
	sumsMu    sync.Mutex
	sumsCache = map[string]cachedSums{}
)

type cachedSums struct {
	sums map[string]any
	err  error
	at   time.Time
}

// errNoSums means wordpress.org has no checksums for this version (a premium plugin, a
// version that was never released there).
var errNoSums = errors.New("no official checksums")

func fetchJSON(address string, out any) error {
	req, err := http.NewRequest("GET", address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "OtonoPanel-detections")
	resp, err := wpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return errNoSums
	}
	if resp.StatusCode != 200 {
		return statusError{req.URL.Host, resp.StatusCode, ""}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// statusError is an answer other than 200 (and 404, where that means "none").
type statusError struct {
	host string
	code int
	what string
}

func (e statusError) Error() string { return fmt.Sprintf("%s answered %d%s", e.host, e.code, e.what) }

// passing: wordpress.org may answer otherwise soon: no connection, or a fault of its own.
func passing(err error) bool {
	var u *url.Error
	var s statusError
	return errors.As(err, &u) || errors.As(err, &s) && (s.code >= 500 || s.code == 429)
}

// cached returns an answer of up to a day (errSoon: an hour) or fetches a new one.
func cached(key string, fetch func() (map[string]any, error)) (map[string]any, error) {
	sumsMu.Lock()
	if c, ok := sumsCache[key]; ok && time.Since(c.at) < 24*time.Hour {
		sumsMu.Unlock()
		return c.sums, c.err
	}
	sumsMu.Unlock()
	sums, err := fetch()
	// A network failure is not remembered: the next run tries again. errSoon is, for an hour.
	at := time.Now()
	if err == errSoon {
		at = at.Add(-23 * time.Hour)
	}
	if err == nil || err == errNoSums || err == errSoon {
		sumsMu.Lock()
		if len(sumsCache) > 2000 {
			sumsCache = map[string]cachedSums{}
		}
		sumsCache[key] = cachedSums{sums, err, at}
		sumsMu.Unlock()
	}
	return sums, err
}

// coreChecksums returns {path: md5} of the PHP files of a core release (the locale's
// build, else en_US).
func coreChecksums(version, locale string) (map[string]any, error) {
	if !wpVersionRE.MatchString(version) || !wpLocaleRE.MatchString(locale) {
		return nil, errors.New("invalid version or locale")
	}
	return cached("core|"+version+"|"+locale, func() (map[string]any, error) {
		for _, loc := range []string{locale, "en_US"} {
			var out struct {
				Checksums json.RawMessage `json:"checksums"`
			}
			address := "https://api.wordpress.org/core/checksums/1.0/?version=" + url.QueryEscape(version) + "&locale=" + url.QueryEscape(loc)
			if err := fetchJSON(address, &out); err != nil {
				return nil, err
			}
			sums := map[string]string{}
			if json.Unmarshal(out.Checksums, &sums) != nil || len(sums) == 0 {
				continue // "checksums": false for an unknown locale
			}
			php := map[string]any{}
			for path, sum := range sums {
				if phpFileRE.MatchString(path) && !strings.HasPrefix(path, "wp-content/") {
					php[path] = sum
				}
			}
			return php, nil
		}
		return nil, errNoSums
	})
}

// pluginListed reports whether wordpress.org has a plugin of that slug (404: it has not).
func pluginListed(slug string) (bool, error) {
	if !wpSlugRE.MatchString(slug) {
		return false, nil
	}
	_, err := cached("plugininfo|"+slug, func() (map[string]any, error) {
		var out struct{ Slug string }
		if err := fetchJSON("https://api.wordpress.org/plugins/info/1.0/"+url.PathEscape(slug)+".json", &out); err != nil {
			return nil, err
		}
		return map[string]any{"slug": out.Slug}, nil
	})
	if errors.Is(err, errNoSums) {
		return false, nil
	}
	return err == nil, err
}

// pluginChecksums returns {path: md5 or [md5...]} of the PHP files of a plugin release.
func pluginChecksums(slug, version string) (map[string]any, error) {
	if !wpSlugRE.MatchString(slug) || !wpVersionRE.MatchString(version) {
		return nil, errNoSums
	}
	return cached("plugin|"+slug+"|"+version, func() (map[string]any, error) {
		var out struct {
			Files map[string]struct {
				MD5 json.RawMessage `json:"md5"`
			} `json:"files"`
		}
		if err := fetchJSON("https://downloads.wordpress.org/plugin-checksums/"+url.PathEscape(slug)+"/"+url.PathEscape(version)+".json", &out); err != nil {
			return nil, err
		}
		php := map[string]any{}
		for path, f := range out.Files {
			if !phpFileRE.MatchString(path) || len(php) >= 8000 {
				continue
			}
			var one string
			var many []string
			if json.Unmarshal(f.MD5, &one) == nil && one != "" {
				php[path] = one
			} else if json.Unmarshal(f.MD5, &many) == nil && len(many) > 0 {
				php[path] = many
			}
		}
		return php, nil
	})
}

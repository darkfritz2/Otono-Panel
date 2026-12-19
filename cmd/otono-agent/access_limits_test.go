package main

import (
	"strings"
	"testing"
)

// A type for a PHP extension in .htaccess could show the source of a site's scripts.
func TestHtaccessMimePHP(t *testing.T) {
	entry := func(ext string) map[string]any {
		return map[string]any{"types": []any{map[string]any{"type": "text/plain", "extensions": ext}}}
	}
	for _, ext := range []string{"php", ".PHP", "txt phtml", "phar", "php8"} {
		if _, _, err := renderHtaccess("mime", entry(ext)); err == nil {
			t.Errorf("%q accepted", ext)
		}
	}
	if lines, _, err := renderHtaccess("mime", entry("wasm")); err != nil || len(lines) != 1 {
		t.Errorf("wasm: %v %v", lines, err)
	}
}

// A page behind a folder password must not reach the page cache.
func TestNginxCacheSkipsPasswords(t *testing.T) {
	lines := nginxCacheLines("otono_x", 60)
	for _, want := range []string{"proxy_no_cache $http_authorization;", "proxy_cache_bypass $http_cache_control $http_authorization;", "proxy_cache_valid 200 301 302 60s;"} {
		if !strings.Contains(lines, want) {
			t.Errorf("missing %q in\n%s", want, lines)
		}
	}
}

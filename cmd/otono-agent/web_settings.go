package main

// Per-site web settings rendered into the site configs by siteApply: custom error pages,
// MIME types, Apache handlers and compression. Every value comes from a panel user, so
// all of it is checked again here before it reaches nginx or Apache.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	webExtRE  = regexp.MustCompile(`^[a-z0-9]{1,15}$`)
	webMimeRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]{0,63}/[a-z0-9][a-z0-9.+-]{0,63}$`)
	// Extensions that run PHP must never be remapped: a wrong type or handler would
	// serve source code (with database passwords) as plain text.
	webPHPExtRE = regexp.MustCompile(`^(php[0-9]?|phtml|phar|pht|phps)$`)
	// Handlers a user may map: no cgi-script (it would run as the web server user), no
	// PHP (the FPM pools run .php files only, and other extensions are often uploads).
	webHandlers = map[string]bool{"default-handler": true, "server-parsed": true, "send-as-is": true, "type-map": true}
	// Error codes with an editable page.
	webErrorCodes = []int{400, 401, 403, 404, 500, 502, 503, 504}
	// Compressed when compression is on and the site names no types.
	webDefaultGzipTypes = []string{"text/plain", "text/css", "text/xml", "application/javascript", "application/json", "application/xml", "application/rss+xml", "image/svg+xml"}
)

const webErrorDir = "otono-errors" // inside the document root

// webSettings holds the generated directives of one site, per place they go.
type webSettings struct {
	nginxServer    string // directives at server level
	nginxLocations string // extra locations, added at the end of the server block
	apache         string // directives inside the Apache virtual host
}

// pairs reads a list of {ext, <field>} objects.
func pairs(payload map[string]any, key, field string) [][2]string {
	out := [][2]string{}
	for _, raw := range anySlice(payload[key]) {
		item, _ := raw.(map[string]any)
		out = append(out, [2]string{strings.ToLower(str(item, "ext")), str(item, field)})
	}
	return out
}

// validWebExt accepts a short extension that does not run PHP.
func validWebExt(ext string) error {
	if !webExtRE.MatchString(ext) {
		return fmt.Errorf("invalid extension %q", ext)
	}
	if webPHPExtRE.MatchString(ext) {
		return fmt.Errorf("the .%s extension runs PHP and cannot be remapped", ext)
	}
	return nil
}

// siteWebSettings builds the directives for one site. root is the checked document root.
// MIME types are not applied to OpenLiteSpeed sites (the API refuses them there).
func siteWebSettings(payload map[string]any, engine, root string) (webSettings, error) {
	var ws webSettings

	switch str(payload, "compression") {
	case "", "off":
	case "on":
		types := []string{}
		for _, raw := range anySlice(payload["compressionTypes"]) {
			value := strings.ToLower(strings.TrimSpace(fmt.Sprint(raw)))
			// Longer names overflow nginx's types hash (bucket size 64) and fail nginx -t.
			if !webMimeRE.MatchString(value) || len(value) > 40 {
				return ws, fmt.Errorf("invalid compression type %q", value)
			}
			if value != "text/html" {
				types = append(types, value)
			} // nginx always compresses text/html
		}
		if len(types) == 0 {
			types = webDefaultGzipTypes
		}
		if len(types) > 50 {
			return ws, errors.New("at most 50 compression types")
		}
		if !nginxFront() {
			ws.apache += "    <IfModule deflate_module>\n        AddOutputFilterByType DEFLATE text/html " + strings.Join(types, " ") + "\n    </IfModule>\n"
		}
		ws.nginxServer += "    gzip on;\n    gzip_vary on;\n    gzip_proxied any;\n    gzip_comp_level 5;\n    gzip_min_length 256;\n    gzip_types " + strings.Join(types, " ") + ";\n"
	default:
		return ws, errors.New("compression must be on or off")
	}

	mimeTypes := pairs(payload, "mimeTypes", "type")
	handlers := pairs(payload, "handlers", "handler")
	if len(mimeTypes) > 50 || len(handlers) > 50 {
		return ws, errors.New("at most 50 MIME types and 50 handlers")
	}
	for _, item := range mimeTypes {
		ext, mime := item[0], strings.ToLower(item[1])
		if err := validWebExt(ext); err != nil {
			return ws, err
		}
		if !webMimeRE.MatchString(mime) {
			return ws, fmt.Errorf("invalid MIME type %q", mime)
		}
		switch engine {
		case "nginx":
			ws.nginxLocations += fmt.Sprintf("    location ~* \\.%s$ { types { } default_type %s; try_files $uri $uri/ /index.php?$query_string; }\n", ext, mime)
		case "apache":
			ws.apache += fmt.Sprintf("    AddType %s .%s\n", mime, ext)
		}
	}
	// Handlers only apply to Apache. A site moved to another engine keeps them stored
	// (the API refuses new ones there) and must still apply.
	if engine != "apache" {
		handlers = nil
	}
	ssi := false
	for _, item := range handlers {
		ext, handler := item[0], item[1]
		if err := validWebExt(ext); err != nil {
			return ws, err
		}
		if !webHandlers[handler] {
			return ws, fmt.Errorf("handler %q is not allowed", handler)
		}
		switch handler {
		case "server-parsed":
			ssi = true
			ws.apache += fmt.Sprintf("    AddOutputFilter INCLUDES .%s\n    AddType text/html .%s\n", ext, ext)
		default:
			ws.apache += fmt.Sprintf("    AddHandler %s .%s\n", handler, ext)
		}
	}
	if ssi {
		// Server-side includes without exec: no commands, no CGI.
		ws.apache += fmt.Sprintf("    <Directory %s>\n        Options +IncludesNOEXEC\n    </Directory>\n", root)
	}

	// Error pages: <root>/otono-errors/<code>.html, regular files only.
	pages := false
	for _, code := range webErrorCodes {
		info, err := os.Lstat(filepath.Join(root, webErrorDir, fmt.Sprintf("%d.html", code)))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		page := fmt.Sprintf("/%s/%d.html", webErrorDir, code)
		switch {
		case engine == "apache" && !nginxFront():
			// Apache answers clients itself, 502 to 504 included.
			ws.apache += fmt.Sprintf("    ErrorDocument %d %s\n", code, page)
		case engine == "nginx" || code >= 502:
			// nginx itself answers 502 to 504 when the backend is down.
			ws.nginxServer += fmt.Sprintf("    error_page %d %s;\n", code, page)
			pages = true
		case engine == "apache":
			ws.apache += fmt.Sprintf("    ErrorDocument %d %s\n", code, page)
		}
		// OpenLiteSpeed: pages below 502 only through its own .htaccess handling.
	}
	if pages {
		// The page is opened by nginx: no symlinks the account does not own.
		ws.nginxLocations += fmt.Sprintf("    location ^~ /%s/ { root %s; internal; disable_symlinks if_not_owner from=%s; }\n", webErrorDir, root, symlinkBase(root))
	}
	return ws, nil
}

// apply adds the nginx parts to a site's server block (built by siteApply).
func (ws webSettings) apply(config string) string {
	if ws.nginxServer != "" {
		if at := strings.Index(config, "    server_name "); at >= 0 {
			if end := strings.Index(config[at:], "\n"); end >= 0 {
				cut := at + end + 1
				config = config[:cut] + ws.nginxServer + config[cut:]
			}
		}
	}
	if ws.nginxLocations != "" && strings.HasSuffix(config, "}\n") {
		config = strings.TrimSuffix(config, "}\n") + ws.nginxLocations + "}\n"
	}
	return config
}

// Package webpages holds the server's standard pages: the page of a new account's site, of a
// suspended account's sites, and of a name that points to the server but has no site. The
// API checks and previews them, the worker picks whose page applies, the agent renders them.
package webpages

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"html"
	"regexp"
	"strings"
	"unicode/utf8"

	xhtml "golang.org/x/net/html"
)

// The kinds of page.
const (
	NewSite   = "newsite"
	Suspended = "suspended"
	CatchAll  = "catchall"
)

// MaxBytes is the size limit of a page.
const MaxBytes = 64 << 10

// Page is a stored page: its HTML and the address {{contact}} stands for.
type Page struct {
	Content string `json:"content"`
	Contact string `json:"contact"`
}

// Known reports whether kind is one of the pages.
func Known(kind string) bool { return kind == NewSite || kind == Suspended || kind == CatchAll }

var (
	doctypeRE = regexp.MustCompile(`(?i)^\s*<!doctype[^>]*>`)
	contactRE = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)
	// serverCode is what a web server or PHP could run if a site's own settings parse .html.
	serverCode = []string{"<?", "<%", "<!--#"}
	newSiteRE  = regexp.MustCompile(`\n<!-- otono:new-site ([0-9a-f]{64}) -->\n$`)
)

// catchAllMark ends the catch-all page, so the agent never replaces an index.html that an
// administrator put there by hand.
const catchAllMark = "\n<!-- otono:catch-all -->\n"

// oldNewSite is in the page that accounts get while no page is set.
const oldNewSite = "<p>Hosted by Otono Panel v3.</p>"

// Validate checks a page someone wrote. The agent runs it again on what it receives.
func Validate(p Page) error {
	if strings.TrimSpace(p.Content) == "" {
		return errors.New("the page is empty")
	}
	if len(p.Content) > MaxBytes {
		return errors.New("the page is larger than 64 KB")
	}
	if !utf8.ValidString(p.Content) || strings.ContainsRune(p.Content, 0) {
		return errors.New("the page is not plain text")
	}
	for _, mark := range serverCode {
		if strings.Contains(p.Content, mark) {
			return errors.New("the page holds server-side code (" + mark + "); only HTML is allowed")
		}
	}
	if p.Contact != "" && (len(p.Contact) > 190 || !contactRE.MatchString(p.Contact)) {
		return errors.New("the contact address is not a valid email address")
	}
	if p.Contact == "" && strings.Contains(p.Content, "{{contact}}") {
		return errors.New("fill in the contact address, or take {{contact}} out of the page")
	}
	return nil
}

// Render fills the placeholders, escaped, and adds the line that keeps search engines from
// listing the page. domain is ignored for the catch-all page, which answers for any name.
func Render(kind string, p Page, domain string) string {
	content := strings.ReplaceAll(p.Content, "{{contact}}", html.EscapeString(p.Contact))
	if kind == CatchAll {
		content = fillVisited(content)
	} else {
		content = strings.ReplaceAll(content, "{{domain}}", html.EscapeString(domain))
	}
	// First in the document, whatever the page's own markup is: the HTML parser puts a leading
	// <meta> into the head and then goes on with the page's <html> and <head>.
	content = "<!DOCTYPE html>\n<meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex, nofollow\">\n" +
		strings.TrimLeft(doctypeRE.ReplaceAllString(content, ""), "\r\n")
	switch kind {
	case NewSite:
		sum := sha256.Sum256([]byte(content))
		content += "\n<!-- otono:new-site " + hex.EncodeToString(sum[:]) + " -->\n"
	case CatchAll:
		content += catchAllMark
	}
	return content
}

// fillVisited replaces {{domain}} in the catch-all page, a static file that answers for any
// name: the browser puts the visited name into the text. In a title, an attribute or a
// script, where no element can stand, it is "this address".
func fillVisited(content string) string {
	if !strings.Contains(content, "{{domain}}") {
		return content
	}
	var b strings.Builder
	z := xhtml.NewTokenizer(strings.NewReader(content))
	raw := "" // the element whose content is text only: title, script, ...
	for {
		kind := z.Next()
		text := string(z.Raw())
		with := "this address"
		switch kind {
		case xhtml.StartTagToken:
			name, _ := z.TagName()
			switch string(name) {
			case "title", "script", "style", "textarea", "noscript", "iframe", "noembed", "noframes", "xmp":
				raw = string(name)
			}
		case xhtml.EndTagToken:
			if name, _ := z.TagName(); string(name) == raw {
				raw = ""
			}
		case xhtml.TextToken:
			if raw == "" {
				with = `<span data-otono-domain>this address</span>`
			}
		}
		b.WriteString(strings.ReplaceAll(text, "{{domain}}", with))
		if kind == xhtml.ErrorToken {
			break
		}
	}
	return b.String() + "\n<script>document.querySelectorAll('[data-otono-domain]').forEach(function (e) { e.textContent = location.hostname; });</script>"
}

// IsNewSite reports whether raw is a new-site page nobody has changed since the panel wrote
// it. An import or a restore deletes that page, and must never delete one a customer edited.
func IsNewSite(raw []byte) bool {
	if len(raw) < 1024 && strings.Contains(string(raw), oldNewSite) {
		return true
	}
	m := newSiteRE.FindSubmatchIndex(raw)
	if m == nil {
		return false
	}
	sum := sha256.Sum256(raw[:m[0]])
	return hex.EncodeToString(sum[:]) == string(raw[m[2]:m[3]])
}

// IsCatchAll reports whether raw is a catch-all page the panel wrote.
func IsCatchAll(raw []byte) bool { return strings.HasSuffix(string(raw), catchAllMark) }

// Standard is the text the editor starts with, and a suspended site's page after a reset.
func Standard(kind string) string {
	title, body := "", ""
	switch kind {
	case NewSite:
		title = "{{domain}}"
		body = "<h1>{{domain}}</h1>\n    <p>This website is ready, but has no content yet.</p>"
	case Suspended:
		title = "Website unavailable"
		body = "<h1>This website is unavailable</h1>\n    <p>{{domain}} is suspended at the moment.</p>\n    <p>If it is your website, please contact your hosting provider.</p>"
	case CatchAll:
		title = "No website here"
		body = "<h1>No website here</h1>\n    <p>{{domain}} points to this server, but no website is set up for it.</p>"
	}
	return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>` + title + `</title>
  <style>
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #f5f5f3; color: #222; font: 18px/1.6 system-ui, sans-serif; }
    main { max-width: 34rem; padding: 2rem; text-align: center; overflow-wrap: anywhere; }
    h1 { font-size: 1.8rem; line-height: 1.25; }
  </style>
</head>
<body>
  <main>
    ` + body + `
  </main>
</body>
</html>
`
}

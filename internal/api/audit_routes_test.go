package api

import (
	"cmp"
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// notAudited are the writing routes without an audit entry: they only read or test something, or set
// a user's own display choice. Adding one here is a review decision.
var notAudited = map[string]bool{
	"PUT /api/me/language": true, "PUT /api/me/design": true, "POST /api/me/identities": true, // the link itself is audited (oidc.go)
	"POST /api/2fa/setup":       true, // enable is audited
	"POST /join/progress":       true, // a joining server's status line; the join itself is audited
	"POST /api/nodes/{id}/test": true, "POST /api/server/dns-clusters/{id}/test": true, "POST /api/backup-destinations/{id}/test": true,
	"POST /api/webhooks/{id}/test": true, "POST /api/server/database-servers/{id}/test": true, "POST /api/server/database-moves/check": true, "POST /api/notifications/test": true,
	"POST /api/monitoring/test-alert": true, "POST /api/tools/dns": true, "POST /api/tools/traceroute": true,
	"POST /autodiscover/autodiscover.xml": true, "POST /api/dns/template/preview": true, "POST /api/server/web-pages/preview": true,
	"POST /api/reseller/web-pages/preview": true, "POST /api/mailfilter/simulate": true, "POST /api/mailfilter/analyse": true,
	"POST /api/migrations/accounts": true, "POST /api/migrations/inspect": true, "POST /api/server/bandwidth": true,
	"POST /api/monitoring/monitor/refresh": true, "POST /api/monitoring/collect": true, "POST /api/server/updates/check": true,
	"POST /api/server/drift": true,
}

// TestWritingRoutesAreAudited fails for a new route that changes something and leaves no trace.
func TestWritingRoutesAreAudited(t *testing.T) {
	pkgs, err := parser.ParseDir(token.NewFileSet(), ".", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string][]string{}  // function or method -> what it calls
	handlers := map[string]string{} // route -> its handler, or the route itself for a function written in place
	for route, handler := range registeredRoutes(t) {
		handlers[route] = cmp.Or(handler.name, route)
	}
	for name, file := range pkgs["api"].Files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch f := call.Fun.(type) {
				case *ast.Ident:
					calls[fn.Name.Name] = append(calls[fn.Name.Name], f.Name)
				case *ast.SelectorExpr:
					calls[fn.Name.Name] = append(calls[fn.Name.Name], f.Sel.Name)
					if f.Sel.Name == "HandleFunc" && len(call.Args) == 2 {
						pattern, isText := call.Args[0].(*ast.BasicLit)
						if _, inPlace := call.Args[1].(*ast.FuncLit); !isText || !inPlace {
							return true
						}
						route := strings.Trim(pattern.Value, `"`) // a function literal: what it calls itself
						ast.Inspect(call.Args[1], func(n ast.Node) bool {
							if inner, ok := n.(*ast.CallExpr); ok {
								if f, ok := inner.Fun.(*ast.SelectorExpr); ok {
									calls[route] = append(calls[route], f.Sel.Name)
								}
							}
							return true
						})
					}
				}
				return true
			})
		}
	}
	var audits func(name string, seen map[string]bool) bool
	audits = func(name string, seen map[string]bool) bool {
		if name == "Audit" {
			return true
		}
		if seen[name] {
			return false
		}
		seen[name] = true
		for _, called := range calls[name] {
			if audits(called, seen) {
				return true
			}
		}
		return false
	}
	for pattern, handler := range handlers {
		if method, _, _ := strings.Cut(pattern, " "); method == "GET" || !strings.Contains(pattern, " ") {
			continue
		}
		own, listed, exempt := audits(handler, map[string]bool{}), routeAudit[pattern] != "", notAudited[pattern]
		if !own && !listed && !exempt {
			t.Errorf("%s (%s) leaves no audit entry: add it to routeAudit", pattern, handler)
		}
		if own && listed {
			t.Errorf("%s (%s) would leave two audit entries", pattern, handler)
		}
	}
	for pattern := range routeAudit {
		if handlers[pattern] == "" {
			t.Errorf("routeAudit has %s, which is no route", pattern)
		}
	}
}

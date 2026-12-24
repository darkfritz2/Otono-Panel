package api

// Routes are authorized inside each handler, not in the middleware (it only authenticates).
// This test parses the package and fails when a registered handler cannot reach a role check,
// so a new route that forgets requireAdmin or accountScope is caught before it ships.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// roleGuards are the functions that reject a user by role, account or reseller ownership.
var roleGuards = map[string]bool{"requireAdmin": true, "accountScope": true, "requireAccountFeature": true, "currentAccount": true, "resellerByUser": true, "authorizeAccountAction": true,
	// joiningNode guards the /join/ routes of a server that is being added: its token, not a user.
	"joiningNode": true}

// publicRoutes need no signed-in user: the middleware lets them through unauthenticated
// (mail client autoconfig lives outside /api/, which the middleware does not guard).
var publicRoutes = map[string]bool{
	"GET /api/health": true, "POST /api/auth/login": true, "POST /api/auth/password-reset": true,
	"POST /api/auth/password-reset/confirm": true, "GET /api/auth/sso": true, "POST /api/auth/logout": true,
	"GET /api/branding": true, "GET /api/i18n": true, "GET /api/i18n/{code}": true, "GET /": true, "GET /favicon.svg": true,
	"GET /api/auth/oidc/start": true, "GET /api/auth/oidc/callback": true, "POST /api/auth/oidc/finish": true,
	"GET /mail/config-v1.1.xml": true, "POST /autodiscover/autodiscover.xml": true,
	"GET /join/join.sh": true, // the script a new server runs; it holds no secret
}

// selfRoutes serve any signed-in role but only touch the caller's own user row or session.
// Each must still read the caller (currentUser or sessionFrom); adding a route here is a review decision.
var selfRoutes = map[string]bool{
	"GET /api/me": true, "GET /api/me/contact": true, "PUT /api/me/contact": true, "GET /api/me/language": true,
	"GET /api/me/design": true, "PUT /api/me/design": true, "PUT /api/me/language": true, "GET /api/2fa": true, "POST /api/2fa/setup": true, "POST /api/2fa/enable": true,
	"POST /api/2fa/disable": true, "POST /api/account/password": true, "GET /api/security/password-policy/me": true,
	"GET /api/me/identities": true, "POST /api/me/identities": true, "DELETE /api/me/identities/{id}": true,
}

func TestEveryRouteReachesRoleGuard(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	refs := map[string]map[string]bool{} // function or method name -> names it references
	var serverFile *ast.File
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		if name == "server.go" {
			serverFile = f
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			set := refs[fn.Name.Name]
			if set == nil {
				set = map[string]bool{}
				refs[fn.Name.Name] = set
			}
			// Over-approximate: any identifier or selector named in the body counts as reachable.
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.Ident:
					set[x.Name] = true
				case *ast.SelectorExpr:
					set[x.Sel.Name] = true
				}
				return true
			})
		}
	}
	guarded := map[string]bool{}
	var reaches func(name string, seen map[string]bool) bool
	reaches = func(name string, seen map[string]bool) bool {
		if roleGuards[name] || guarded[name] {
			return true
		}
		if seen[name] {
			return false
		}
		seen[name] = true
		for ref := range refs[name] {
			if _, isFunc := refs[ref]; (isFunc || roleGuards[ref]) && reaches(ref, seen) {
				guarded[name] = true
				return true
			}
		}
		return false
	}

	// Self-check: handlers with no guard must stay unguarded, or the analysis matches everything.
	for _, open := range []string{"favicon", "health", "getLocale"} {
		if reaches(open, map[string]bool{}) {
			t.Fatalf("%s reached a role guard: the reachability analysis is too loose", open)
		}
	}

	var unguarded []string
	routes := 0
	ast.Inspect(serverFile, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 2 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") {
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok {
			return true
		}
		pattern, _ := strconv.Unquote(lit.Value)
		handler, ok := call.Args[1].(*ast.SelectorExpr)
		if !ok {
			return true // inline handlers (static assets) are checked by hand
		}
		routes++
		if selfRoutes[pattern] {
			if r := refs[handler.Sel.Name]; !r["currentUser"] && !r["sessionFrom"] {
				unguarded = append(unguarded, pattern+" -> "+handler.Sel.Name+" (self route does not read the caller)")
			}
			return true
		}
		if !publicRoutes[pattern] && !reaches(handler.Sel.Name, map[string]bool{}) {
			unguarded = append(unguarded, pattern+" -> "+handler.Sel.Name)
		}
		return true
	})
	if routes < 100 {
		t.Fatalf("found only %d routes in server.go: the parser no longer matches the registration code", routes)
	}
	sort.Strings(unguarded)
	for _, u := range unguarded {
		t.Errorf("route has no role check: %s", u)
	}
}

// TestAdminOnlyPrefixes: the middleware closes adminOnlyPrefixes to everyone but admins, so
// a handler there that serves another role would silently stop working. Every route under
// those prefixes must start with requireAdmin, and the matching must be by path segment.
func TestAdminOnlyPrefixes(t *testing.T) {
	if !adminOnlyPath("/api/server/ips") || !adminOnlyPath("/api/server") || adminOnlyPath("/api/serverx") || adminOnlyPath("/api/account/sites") {
		t.Fatal("adminOnlyPath matches by path segment")
	}
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi os.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	firstIsAdmin := map[string]bool{}
	var routes [][2]string
	for _, pkg := range pkgs {
		for _, file := range pkg.Files {
			ast.Inspect(file, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.FuncDecl:
					if x.Body != nil && len(x.Body.List) > 0 {
						if ifs, ok := x.Body.List[0].(*ast.IfStmt); ok {
							if u, ok := ifs.Cond.(*ast.UnaryExpr); ok {
								if call, ok := u.X.(*ast.CallExpr); ok {
									if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "requireAdmin" {
										firstIsAdmin[x.Name.Name] = true
									}
								}
							}
						}
					}
				case *ast.CallExpr:
					if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "HandleFunc" && len(x.Args) == 2 {
						if lit, ok := x.Args[0].(*ast.BasicLit); ok {
							if h, ok := x.Args[1].(*ast.SelectorExpr); ok {
								pattern, _ := strconv.Unquote(lit.Value)
								routes = append(routes, [2]string{pattern, h.Sel.Name})
							}
						}
					}
				}
				return true
			})
		}
	}
	checked := 0
	for _, r := range routes {
		_, path, _ := strings.Cut(r[0], " ")
		if adminOnlyPath(path) {
			checked++
			if !firstIsAdmin[r[1]] {
				t.Errorf("%s (%s) is under an admin-only prefix but does not start with requireAdmin", r[0], r[1])
			}
		}
	}
	if checked < 100 {
		t.Fatalf("only %d admin-only routes found: the parser missed the routes", checked)
	}
}

// TestCSFFrameKey: the CSF frame's key names its session and changes with the CSRF token.
func TestCSFFrameKey(t *testing.T) {
	a := &session{TokenHash: strings.Repeat("ab", 32), CSRF: "one"}
	b := &session{TokenHash: a.TokenHash, CSRF: "two"}
	if !csfFrameKeyRE.MatchString(csfFrameKey(a, 3)) || csfFrameKey(a, 3) == csfFrameKey(b, 3) || !strings.HasPrefix(csfFrameKey(a, 3), a.TokenHash+".") {
		t.Errorf("%s %s", csfFrameKey(a, 3), csfFrameKey(b, 3))
	}
	// The key of one server does not open another one's CSF.
	if csfFrameNode(csfFrameKey(a, 3)) != "3" || strings.TrimSuffix(csfFrameKey(a, 3), "3")+"4" == csfFrameKey(a, 4) {
		t.Error("the server of the key can be changed")
	}
}

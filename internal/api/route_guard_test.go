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
	"GET /api/branding": true, "GET /api/i18n": true, "GET /api/i18n/{code}": true, "GET /": true, "GET /favicon.svg": true, "GET /assets/": true,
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
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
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
	for pattern, handler := range registeredRoutes(t) {
		switch {
		case publicRoutes[pattern]:
		case selfRoutes[pattern]:
			if r := refs[handler.name]; !r["currentUser"] && !r["sessionFrom"] {
				unguarded = append(unguarded, pattern+" -> "+handler.name+" (self route does not read the caller)")
			}
		case handler.name == "":
			// A function written in place must start with requireAdmin; anything else gets a method.
			if !handler.admin {
				unguarded = append(unguarded, pattern+" -> function in place that does not start with requireAdmin")
			}
		case !reaches(handler.name, map[string]bool{}):
			unguarded = append(unguarded, pattern+" -> "+handler.name)
		}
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
	checked := 0
	for pattern, handler := range registeredRoutes(t) {
		_, path, _ := strings.Cut(pattern, " ")
		if adminOnlyPath(path) {
			checked++
			if !handler.admin {
				t.Errorf("%s (%s) is under an admin-only prefix but does not start with requireAdmin", pattern, handler.name)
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

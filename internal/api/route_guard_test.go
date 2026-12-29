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

// sessionOps are the agent operations that hand out more than an API token may carry: a shell, a
// sign-on as root, a key the panel trusts as root. A route whose handler runs one, itself or
// through a helper it calls, must refuse a request without a panel session in its own body
// (sessionFrom(r) == nil, or the same on a variable that holds it): TestEveryRouteReachesRoleGuard
// only proves that some role check is named, and a token of an administrator passes requireAdmin.
// A new operation of that kind is added here.
// shortcut: the comparison is looked for, not what follows it; a guard that compares and then lets
// the request through is a reviewer's to find.
var sessionOps = map[string]bool{"pty.root": true, "pty.user": true, "pma.sso": true, "csf.ui": true, "node.enroll": true, "node.cert": true,
	"imunify.login": true, "terminal.root": true, "terminal.exec": true, "root-terminal.enable": true}

func TestRootLevelRoutesNeedSession(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string]map[string]bool{} // function -> names it references
	runs := map[string]string{}           // function -> the sessionOps literal in its body
	guards := map[string]bool{}           // function -> it compares the session with nil
	session := func(e ast.Expr) bool {
		call, ok := e.(*ast.CallExpr)
		if !ok {
			return false
		}
		name, ok := call.Fun.(*ast.Ident)
		return ok && name.Name == "sessionFrom"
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
			set := map[string]bool{}
			calls[fn.Name.Name] = set
			held := map[string]bool{} // variables set from sessionFrom
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.AssignStmt:
					if id, ok := x.Lhs[0].(*ast.Ident); ok && len(x.Rhs) == 1 && session(x.Rhs[0]) {
						held[id.Name] = true
					}
				case *ast.BinaryExpr:
					id, _ := x.X.(*ast.Ident)
					if y, ok := x.Y.(*ast.Ident); ok && y.Name == "nil" && x.Op == token.EQL && (session(x.X) || (id != nil && held[id.Name])) {
						guards[fn.Name.Name] = true
					}
				}
				switch x := n.(type) {
				case *ast.Ident:
					set[x.Name] = true
				case *ast.SelectorExpr:
					set[x.Sel.Name] = true
				case *ast.BasicLit:
					if x.Kind == token.STRING && sessionOps[strings.Trim(x.Value, "\"`")] {
						runs[fn.Name.Name] = strings.Trim(x.Value, "\"`")
					}
				}
				return true
			})
		}
	}
	if len(runs) < len(sessionOps) {
		t.Fatalf("only %d of the %d operations were found in the handlers: the list or the search is out of date (%v)", len(runs), len(sessionOps), runs)
	}
	// The handler itself, or a helper it names (one step: further away, names start to collide).
	opOf := func(handler string) string {
		if op := runs[handler]; op != "" {
			return op
		}
		for ref := range calls[handler] {
			if op := runs[ref]; op != "" {
				return op
			}
		}
		return ""
	}
	checked := 0
	for pattern, handler := range registeredRoutes(t) {
		op := opOf(handler.name)
		if handler.name == "" || op == "" {
			continue
		}
		checked++
		if !guards[handler.name] {
			t.Errorf("%s -> %s runs %s without refusing a request that has no panel session (sessionFrom(r) == nil)", pattern, handler.name, op)
		}
	}
	if checked < len(sessionOps)-1 { // node.cert and node.enroll may share a route's helper
		t.Errorf("only %d routes were checked", checked)
	}
}

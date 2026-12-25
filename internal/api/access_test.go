package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"testing"

	"otonopanel/v3/internal/store"
)

// routeHandler is what a route runs: a method's name, or "" for a function written in place.
type routeHandler struct {
	name  string
	admin bool // starts with requireAdmin
}

// registeredRoutes reads every route of the panel from its source, the prefix loop included. A
// registration it cannot read fails the test: one that is passed over is one nobody checks.
func registeredRoutes(t *testing.T) map[string]routeHandler {
	t.Helper()
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	startsWithAdmin := func(body *ast.BlockStmt) bool {
		for _, stmt := range body.List {
			ifs, ok := stmt.(*ast.IfStmt)
			if !ok {
				return false
			}
			if not, ok := ifs.Cond.(*ast.UnaryExpr); ok {
				if call, ok := not.X.(*ast.CallExpr); ok {
					if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "requireAdmin" {
						return true
					}
				}
			}
			return false
		}
		return false
	}
	admin := map[string]bool{}
	for _, file := range pkgs["api"].Files {
		for _, d := range file.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Body != nil && startsWithAdmin(fn.Body) {
				admin[fn.Name.Name] = true
			}
		}
	}
	routes := map[string]routeHandler{}
	for name, file := range pkgs["api"].Files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 2 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") {
				return true
			}
			if mux, ok := sel.X.(*ast.Ident); !ok || mux.Name != "mux" {
				t.Errorf("%s: a route registered on something other than mux: teach this test to read it", name)
				return true
			}
			var handler routeHandler
			switch h := call.Args[1].(type) {
			case *ast.SelectorExpr:
				handler = routeHandler{h.Sel.Name, admin[h.Sel.Name]}
			case *ast.FuncLit:
				handler.admin = startsWithAdmin(h.Body)
			}
			text, variable := "", false
			var walk func(e ast.Expr)
			walk = func(e ast.Expr) {
				switch x := e.(type) {
				case *ast.BinaryExpr:
					walk(x.X)
					walk(x.Y)
				case *ast.BasicLit:
					part, _ := strconv.Unquote(x.Value)
					text += part
				case *ast.Ident:
					if x.Name != "prefix" {
						t.Errorf("%s: route built from %q: teach this test to read it", name, x.Name)
					}
					text, variable = text+"PREFIX", true
				default:
					t.Errorf("%s: a route pattern this test cannot read", name)
				}
			}
			walk(call.Args[0])
			if variable {
				routes[strings.Replace(text, "PREFIX", "/api/account", 1)] = handler
				routes[strings.Replace(text, "PREFIX", "/api/admin", 1)] = handler
			} else {
				routes[text] = handler
			}
			return true
		})
	}
	if len(routes) < 400 {
		t.Fatalf("only %d routes found: the test no longer reads the registration code", len(routes))
	}
	return routes
}

// ownerOnlyRoutes are the routes that extra users and tokens never reach although somebody other
// than an administrator may call them. Adding one here is a review decision.
var ownerOnlyRoutes = map[string]string{
	"GET /api/account/tokens": "account owner", "POST /api/account/tokens": "account owner", "DELETE /api/account/tokens/{id}": "account owner",
	"GET /api/account/users": "account owner", "POST /api/account/users": "account owner", "PATCH /api/account/users/{id}": "account owner",
	"DELETE /api/account/users/{id}": "account owner", "POST /api/account/users/{id}/link": "account owner",
	"POST /api/account/imunify/open": "account owner: the page opens as the account's system user",
	"PATCH /api/branding":            "administrator", "PUT /api/admin/catalog": "administrator",
	"GET /api/mailfilter/conftest": "administrator", "POST /api/mailfilter/simulate": "administrator",
}

func TestAccountRoutesClassified(t *testing.T) {
	routes := registeredRoutes(t)
	for pattern := range accountRoutes {
		if _, ok := routes[pattern]; !ok {
			t.Errorf("accountRoutes lists %q, which is not registered", pattern)
		}
		if _, owner := ownerOnlyRoutes[pattern]; owner {
			t.Errorf("%q is in accountRoutes and in ownerOnlyRoutes", pattern)
		}
		if area := accountRoutes[pattern].area; area != areaBase && area != areaSelf {
			if _, ok := areaByKey(area); !ok {
				t.Errorf("%q names the unknown area %q", pattern, area)
			}
		}
	}
	var open []string
	for pattern, handler := range routes {
		_, path, _ := strings.Cut(pattern, " ")
		_, listed := accountRoutes[pattern]
		_, owner := ownerOnlyRoutes[pattern]
		// Routes below these are for administrators or resellers, by path.
		other := adminOnlyPath(path) || strings.HasPrefix(path, "/api/accounts") || strings.HasPrefix(path, "/api/reseller/") || strings.HasPrefix(path, "/api/admin/")
		if listed && (handler.admin || adminOnlyPath(path)) {
			t.Errorf("%s is for administrators and must not be in accountRoutes", pattern)
		}
		if !listed && !owner && !handler.admin && !other && !publicRoutes[pattern] && strings.HasPrefix(path, "/api/") {
			open = append(open, pattern)
		}
	}
	sort.Strings(open)
	for _, pattern := range open {
		t.Errorf("%s has no area: extra users and API tokens are refused. Add it to routeTable (access_routes.go), or to ownerOnlyRoutes here", pattern)
	}
	for _, f := range store.FeatureCatalog {
		mapped := 0
		for _, keys := range areaFeatures {
			for _, key := range strings.Fields(keys) {
				if key == f.Key {
					mapped++
				}
			}
		}
		if mapped != 1 && store.FeatureAvailable(f.Key) && f.Key != "subusers" && f.Key != "api_tokens" {
			t.Errorf("feature %s is in %d areas of areaFeatures, not one", f.Key, mapped)
		}
	}
}

// grantsToTry: each area alone, and no area at all.
func grantsToTry() []string {
	out := []string{""}
	for _, a := range accessAreas {
		out = append(out, a.Key)
	}
	return out
}

// routeRequest is a request that matches a registered pattern.
func routeRequest(pattern string) (method, path string) {
	method, path, _ = strings.Cut(pattern, " ")
	for strings.Contains(path, "{") {
		a, b := strings.Index(path, "{"), strings.Index(path, "}")
		path = path[:a] + "1" + path[b+1:]
	}
	return method, path
}

// TestGateRefusesEverythingElse walks every route of the panel through the gate, with a user and a
// token of each single area, and compares with a table written here by hand: who gets in is decided
// by the area and the flags, and everything without a rule is refused.
func TestGateRefusesEverythingElse(t *testing.T) {
	routes := registeredRoutes(t)
	mux := http.NewServeMux()
	for pattern := range routes {
		mux.HandleFunc(pattern, func(http.ResponseWriter, *http.Request) {})
	}
	s := &Server{}
	allowed := 0
	for _, area := range grantsToTry() {
		for _, token := range []bool{false, true} {
			for _, readOnly := range []bool{false, true} {
				grant := &accountGrant{accountID: 7, areas: map[string]bool{area: area != ""}, token: token, readOnly: readOnly}
				for pattern := range routes {
					method, path := routeRequest(pattern)
					if !strings.HasPrefix(path, "/api/") {
						continue
					}
					rule, listed := accountRoutes[pattern]
					want := listed && (rule.area == areaBase || (rule.area == areaSelf && !token) || (area != "" && rule.area == area)) &&
						(rule.and == "" || rule.and == area) && !(token && rule.session) &&
						!(readOnly && (rule.write || (method != "GET" && !rule.read)))
					if got := grant.allows(rule, listed, method); got != want {
						t.Errorf("area %q token %v readOnly %v: %s allowed = %v", area, token, readOnly, pattern, got)
					}
					if want {
						allowed++
						continue
					}
					w := httptest.NewRecorder()
					r := withGrant(httptest.NewRequest(method, path, nil), store.User{ID: 1, Username: "zz"}, grant)
					if s.gateAccess(w, r, mux) || w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "area_denied") {
						t.Errorf("area %q token %v: %s went through the gate (%d)", area, token, pattern, w.Code)
					}
				}
			}
		}
	}
	if allowed < 300 {
		t.Fatalf("only %d calls allowed: the walk does not test much", allowed)
	}
	// Paths that match no route, or only after cleaning, and methods with no route.
	grant := &accountGrant{accountID: 7, areas: areaSet([]string{"dns"})}
	for _, request := range [][2]string{{"GET", "/api/nothing"}, {"GET", "/api/dns/../account/files"}, {"PUT", "/api/dns/zones"}, {"OPTIONS", "/api/dns/zones"}, {"GET", "/api/dns/zones/"}, {"GET", "/api/account/files"}} {
		r := httptest.NewRequest(request[0], "/", nil)
		r.URL.Path = request[1]
		if s.gateAccess(httptest.NewRecorder(), withGrant(r, store.User{ID: 1}, grant), mux) {
			t.Errorf("%s %s went through the gate", request[0], request[1])
		}
	}
	if !s.gateAccess(httptest.NewRecorder(), withGrant(httptest.NewRequest("HEAD", "/api/dns/zones", nil), store.User{ID: 1}, grant), mux) {
		t.Error("HEAD of an allowed GET is refused")
	}
	// Handler() puts the audit wrapper around the mux: the gate must still find the route.
	if !s.gateAccess(httptest.NewRecorder(), withGrant(httptest.NewRequest("HEAD", "/api/dns/zones", nil), store.User{ID: 1}, grant), s.auditRoutes(mux)) {
		t.Error("an allowed route is refused behind the audit wrapper")
	}
	// A path that is not clean only ever gets a redirect to the clean one, which is checked again.
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	r.URL.Path = "/api//dns/zones"
	if mux.ServeHTTP(w, r); w.Code < 300 || w.Code > 399 {
		t.Errorf("an unclean path is served with status %d", w.Code)
	}
	// Anything but a plain route table is refused: the gate would not know the route.
	if s.gateAccess(httptest.NewRecorder(), withGrant(httptest.NewRequest("GET", "/api/dns/zones", nil), store.User{ID: 1}, grant), http.NotFoundHandler()) {
		t.Error("the gate passes when it cannot name the route")
	}
	if !s.gateAccess(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/account/files", nil), mux) {
		t.Error("the account owner is refused")
	}
}

func TestCleanAreas(t *testing.T) {
	for _, c := range []struct {
		areas []string
		token bool
		want  string
	}{
		{[]string{"dns", "mail", "dns"}, false, "mail,dns"}, {[]string{"terminal"}, false, "terminal"}, {[]string{"terminal"}, true, ""},
		{nil, false, ""}, {[]string{"base"}, false, ""}, {[]string{"self"}, true, ""}, {[]string{"admin"}, true, ""}, {[]string{"dns", "*"}, true, ""}, {[]string{""}, true, ""},
	} {
		got, ok := cleanAreas(c.areas, c.token)
		if strings.Join(got, ",") != c.want || ok != (c.want != "") {
			t.Errorf("cleanAreas(%v, %v) = %v, %v", c.areas, c.token, got, ok)
		}
	}
	// An administrator scope in the areas column gives nothing.
	grant := &accountGrant{areas: areaSet([]string{"admin", "*"}), token: true}
	if len(grant.areaList()) != 0 || grant.full() || grant.has("files") {
		t.Error("an unknown area gives access")
	}
}

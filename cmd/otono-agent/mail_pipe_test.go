package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPipeScriptOK(t *testing.T) {
	for path, ok := range map[string]bool{
		"/home/acct/bin/run.sh":  true,
		"/home/acct/bin/sub/x":   true,
		"/home/acct/bin/":        false,
		"/home/acct/bin":         false,
		"/home/acct/run.sh":      false, // outside ~/bin: postfix_local_t may not exec it
		"/home/acct/bin/../x":    false,
		"/home/acct/bin/.hidden": false,
		"/home/acct/bin//x":      false,
		"/home/other/bin/x":      false,
		"/home/acctx/bin/x":      false,
		"/home/acct/bin/a b":     false,
		"/home/acct/bin/x;id":    false,
		"/home/acct/bin/x|id":    false,
		"/home/acct/bin/x\"":     false,
		"/home/acct/bin/x\nfoo":  false,
		"home/acct/bin/x":        false,
	} {
		if err := pipeScriptOK("/home/acct", path); (err == nil) != ok {
			t.Errorf("%q: got %v, want ok=%v", path, err, ok)
		}
	}
	if pipeScriptOK("/home/acct", "/home/acct/bin/"+strings.Repeat("a", 260)) == nil {
		t.Error("long path accepted")
	}
	if pipeScriptOK("/", "/bin/x") == nil {
		t.Error("home / accepted")
	}
}

func TestPipeAccountRefusesSystemUsers(t *testing.T) {
	for _, name := range []string{"root", "bin", "postfix", "Root", "a;b", ""} {
		if _, _, _, err := pipeAccount(name); err == nil {
			t.Errorf("%q accepted", name)
		}
	}
}

func TestMailPipeRunRefusesRoot(t *testing.T) {
	if os.Getuid() >= 1000 {
		t.Skip("needs a system uid")
	}
	if code := mailPipeRun("/home/acct/bin/x"); code != exNoPerm {
		t.Fatalf("got %d, want %d", code, exNoPerm)
	}
}

func TestPipeAliasRE(t *testing.T) {
	for value, ok := range map[string]bool{
		"otono-pipe-0123456789abcdef01234567@localhost":   true,
		"otono-pipe-0123456789abcdef01234567@example.ro":  false,
		"otono-pipe-0123@localhost":                       false,
		"x-otono-pipe-0123456789abcdef01234567@localhost": false,
	} {
		if pipeAliasRE.MatchString(value) != ok {
			t.Errorf("%q", value)
		}
	}
}

func TestCPanelPipeForwarders(t *testing.T) {
	for dest, want := range map[string]string{
		"|/home/old/bin/Run.sh":                  "/home/acct/bin/Run.sh",
		"|/home2/old/bin/x":                      "/home/acct/bin/x",
		"|/home/old/public_html/x.php":           "",
		"|/usr/local/bin/php -q /home/old/x.php": "",
		"|/home/old/bin/../../etc/x":             "",
		"|/bin/x":                                "",
	} {
		got, err := cpPipeScript(dest, "/home/acct")
		if got != want || (want == "") != (err != nil) {
			t.Errorf("%q: got %q %v, want %q", dest, got, err, want)
		}
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "va"), 0700); err != nil {
		t.Fatal(err)
	}
	va := "tickets: \"|/home/old/bin/Ticket.sh\"\nmixed: a@b.ro, |/home/old/bin/x\nweb: |/home/old/public_html/p.php\n*: |/home/old/bin/x\n"
	if err := os.WriteFile(filepath.Join(dir, "va", "example.ro"), []byte(va), 0600); err != nil {
		t.Fatal(err)
	}
	fwd, catchall, skipped := cpForwarders(dir, []string{"example.ro"}, "/home/acct", nil, "acct", "")
	got := map[string]string{}
	for _, f := range fwd {
		got[f["source"].(string)] = f["destination"].(string)
	}
	if got["tickets@example.ro"] != "|/home/acct/bin/Ticket.sh" || got["mixed@example.ro"] != "a@b.ro" || len(got) != 2 || len(catchall) != 0 {
		t.Fatalf("forwarders %v catchall %v", got, catchall)
	}
	if len(skipped) != 3 { // the mixed pipe, the public_html pipe, the catch-all pipe
		t.Fatalf("skipped %v", skipped)
	}
}

// TestPipeHelperRunsFirst guards the pipe helper's start: it runs as an account user in
// postfix_local_t, so nothing may touch files before mail_pipe.go's init exits. Package var
// initializers run before every init, and init functions run in file name order.
func TestPipeHelperRunsFirst(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Skip("run from the package folder (go test, or the test binary in cmd/otono-agent)")
	}
	// Inits allowed before mail_pipe.go: each returns at once unless its own argv.
	earlyOK := map[string]bool{"file_archive.go": true, "file_images.go": true}
	fileIO := map[string]bool{"os.ReadFile": true, "os.Open": true, "os.OpenFile": true, "os.Stat": true, "os.Lstat": true,
		"os.ReadDir": true, "os.Create": true, "os.WriteFile": true, "os.MkdirAll": true, "exec.Command": true, "fileExists": true}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name.Name == "init" && name < "mail_pipe.go" && !earlyOK[name] {
					t.Errorf("%s has an init that runs before the pipe helper's (mail_pipe.go)", name)
				}
			case *ast.GenDecl:
				if d.Tok != token.VAR {
					continue
				}
				for _, spec := range d.Specs {
					for _, value := range spec.(*ast.ValueSpec).Values {
						ast.Inspect(value, func(n ast.Node) bool {
							if _, ok := n.(*ast.FuncLit); ok {
								return false // a function value is not called at start-up (a called one: below)
							}
							call, ok := n.(*ast.CallExpr)
							if !ok {
								return true
							}
							callee := ""
							switch fun := call.Fun.(type) {
							case *ast.Ident:
								callee = fun.Name
							case *ast.SelectorExpr:
								if pkg, ok := fun.X.(*ast.Ident); ok {
									callee = pkg.Name + "." + fun.Sel.Name
								}
							case *ast.FuncLit: // func(){...}() runs at start-up: look inside
								ast.Inspect(fun.Body, func(m ast.Node) bool {
									if c, ok := m.(*ast.CallExpr); ok {
										if s, ok := c.Fun.(*ast.SelectorExpr); ok {
											if p, ok := s.X.(*ast.Ident); ok && fileIO[p.Name+"."+s.Sel.Name] {
												t.Errorf("%s: a package var initializer calls %s.%s", fset.Position(c.Pos()), p.Name, s.Sel.Name)
											}
										} else if id, ok := c.Fun.(*ast.Ident); ok && fileIO[id.Name] {
											t.Errorf("%s: a package var initializer calls %s", fset.Position(c.Pos()), id.Name)
										}
									}
									return true
								})
							}
							if fileIO[callee] {
								t.Errorf("%s: a package var initializer calls %s", fset.Position(call.Pos()), callee)
							}
							return true
						})
					}
				}
			}
		}
	}
}

// TestPipeConfigureTeardown: the first pipe's main.cf changes are undone by the last one.
func TestPipeConfigureTeardown(t *testing.T) {
	oldMap, oldDir, oldRead, oldWrite := pipeAliasMap, pipeIncludeDir, pipePostconfRead, pipePostconfWrite
	defer func() {
		pipeAliasMap, pipeIncludeDir, pipePostconfRead, pipePostconfWrite = oldMap, oldDir, oldRead, oldWrite
	}()
	defaults := map[string]string{"alias_maps": "hash:/etc/aliases, nis:mail.aliases", "allow_mail_to_commands": "alias, forward"}
	var maincf map[string]string
	pipePostconfRead = func(key string) (pipeSetting, error) {
		value, set := maincf[key]
		if !set {
			value = defaults[key]
		}
		return pipeSetting{Value: value, Set: set, Default: defaults[key]}, nil
	}
	read := func(key string) string { setting, _ := pipePostconfRead(key); return setting.Value }
	pipePostconfWrite = func(set map[string]string, unset []string) error {
		for k, v := range set {
			maincf[k] = v
		}
		for _, k := range unset {
			delete(maincf, k)
		}
		return nil
	}
	same := func(a, b map[string]string) bool {
		if len(a) != len(b) {
			return false
		}
		for k, v := range a {
			if b[k] != v {
				return false
			}
		}
		return true
	}
	for name, tc := range map[string]struct {
		before, want map[string]string
		dropState    bool
		olderBuild   bool   // main.cf has the pipe entries before the first pipe of this build
		byHand       string // appended to alias_maps between the first and the last pipe
	}{
		"explicit alias_maps": {before: map[string]string{"alias_maps": "lmdb:/etc/aliases"}},
		"admin's include":     {before: map[string]string{"allow_mail_to_commands": "alias, forward, include"}},
		"nothing set":         {before: map[string]string{}},
		"no saved state":      {before: map[string]string{"alias_maps": "lmdb:/etc/aliases"}, dropState: true},
		"older build": {before: map[string]string{"alias_maps": "lmdb:/etc/aliases"}, olderBuild: true, // its include may be the admin's: kept
			want: map[string]string{"alias_maps": "lmdb:/etc/aliases", "allow_mail_to_commands": "alias, forward, include"}},
		"changed by hand": {before: map[string]string{"alias_maps": "lmdb:/etc/aliases"}, byHand: "hash:/etc/extra",
			want: map[string]string{"alias_maps": "lmdb:/etc/aliases, hash:/etc/extra"}},
	} {
		dir := t.TempDir()
		pipeAliasMap, pipeIncludeDir = filepath.Join(dir, "otono-pipe-aliases"), filepath.Join(dir, "otono-pipes")
		maincf = map[string]string{}
		for k, v := range tc.before {
			maincf[k] = v
		}
		if tc.olderBuild {
			maincf["alias_maps"] += ", texthash:" + pipeAliasMap
			maincf["allow_mail_to_commands"] = "alias, forward, include"
		}
		if err := pipeConfigure(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := read("alias_maps"); !strings.Contains(got, "texthash:"+pipeAliasMap) {
			t.Fatalf("%s: alias_maps %q", name, got)
		}
		if got := read("allow_mail_to_commands"); !strings.Contains(got, "include") {
			t.Fatalf("%s: allow_mail_to_commands %q", name, got)
		}
		if err := pipeConfigure(); err != nil { // again (a resync): nothing doubles
			t.Fatal(err)
		}
		if tc.dropState {
			_ = os.Remove(pipeStateFile())
		}
		if tc.byHand != "" {
			maincf["alias_maps"] += ", " + tc.byHand
		}
		if err := pipeTeardown(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := tc.want
		if want == nil {
			want = tc.before
		}
		if !same(maincf, want) {
			t.Errorf("%s: main.cf %v, want %v", name, maincf, want)
		}
		if fileExists(pipeAliasMap) || fileExists(pipeIncludeDir) {
			t.Errorf("%s: pipe files left", name)
		}
	}
}

package api

// Trust-boundary tests: input validators that guard paths, names and URLs, and the row
// ownership check that keeps one account out of another account's data.

import (
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"net/http/httptest"
	"testing"

	"otonopanel/v3/internal/store"
)

func TestSafeFilePath(t *testing.T) {
	for _, ok := range []string{"", "public_html", "public_html/index.php", "a/b/c.txt", ".htaccess"} {
		if !safeFilePath(ok) {
			t.Errorf("rejected %q", ok)
		}
	}
	for _, bad := range []string{"/etc/passwd", "../x", "a/../../b", "a/..", `a\b`, "..", "..."} {
		if safeFilePath(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestCleanLeechPath(t *testing.T) {
	if got, ok := cleanLeechPath(" /private/files/ "); !ok || got != "private/files" {
		t.Errorf("got %q %v", got, ok)
	}
	for _, bad := range []string{"", "/", "../x", "a\nb", "a\x00b", "a/../../etc"} {
		if _, ok := cleanLeechPath(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestIsSafeName(t *testing.T) {
	for _, ok := range []string{"a", "db_1", "x2"} {
		if !isSafeName(ok) {
			t.Errorf("rejected %q", ok)
		}
	}
	for _, bad := range []string{"", "A", "a-b", "a b", "a;b", "a.b", "abcdefghijklmnopqrstuvwxyz0123456"} {
		if isSafeName(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestSafeRedirectURL(t *testing.T) {
	for _, ok := range []string{"https://example.test/", "http://example.test/path?q=1"} {
		if !safeRedirectURL(ok) {
			t.Errorf("rejected %q", ok)
		}
	}
	// Values end up in Apache/NGINX config: no quotes, spaces, newlines or other schemes.
	for _, bad := range []string{"javascript:alert(1)", "//example.test", "https://", "https://a.test/\nX", "https://a.test/ x", `https://a.test/"`, "https://a.test/;", "https://a.test/$1", "ftp://a.test/"} {
		if safeRedirectURL(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestValidMailAddr(t *testing.T) {
	for _, ok := range []string{"user@example.test", "First.Last@Example.test"} {
		if !validMailAddr(ok) {
			t.Errorf("rejected %q", ok)
		}
	}
	for _, bad := range []string{"", "@example.test", "user@", "user", "user@exa mple.test", "us er@example.test", "user@example.test\r\nBcc: x@y.test"} {
		if validMailAddr(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestValidNetHost(t *testing.T) {
	for _, ok := range []string{"example.test", "192.0.2.1", "2001:db8::1", "host_1.example.test."} {
		if !validNetHost(ok) {
			t.Errorf("rejected %q", ok)
		}
	}
	// The host is passed to ping/traceroute/dig: an option or shell metacharacter must not pass.
	for _, bad := range []string{"", "-oProxyCommand=x", "a;b", "a b", "a$(id)", "a|b", "a\nb"} {
		if validNetHost(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestValidACMEDirectory(t *testing.T) {
	for _, ok := range []string{"", "https://acme.example.test/directory"} {
		if !validACMEDirectory(ok) {
			t.Errorf("rejected %q", ok)
		}
	}
	for _, bad := range []string{"http://acme.example.test/", "file:///etc/passwd", "https://", "https://a.test/ x", `https://a.test/"`} {
		if validACMEDirectory(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestValidMigrationUsername(t *testing.T) {
	for _, ok := range []string{"abc", "user_1"} {
		if !validMigrationUsername(ok) {
			t.Errorf("rejected %q", ok)
		}
	}
	for _, bad := range []string{"ab", "1user", "User", "us-er", "../x", "abcdefghijklmnopqrstuvwxyz0123456"} {
		if validMigrationUsername(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestValidGitURL(t *testing.T) {
	for _, ok := range []string{"https://git.example.test/r.git", "git@git.example.test:r.git", "file:///home/u/repo"} {
		if !validGitURL(ok) {
			t.Errorf("rejected %q", ok)
		}
	}
	// ext:: and ssh options would run commands; the agent re-checks file:// against the home.
	for _, bad := range []string{"ext::sh -c id", "-uhelp", "ssh://x", "/home/u/repo", ""} {
		if validGitURL(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

// ownerDB is a database/sql driver whose every query returns the owner in owners for the first
// argument, or no row. It lets ownedRow run without MariaDB.
type ownerDB struct{ owners map[int64]int64 }

type ownerConn struct{ db ownerDB }
type ownerStmt struct{ db ownerDB }
type ownerRows struct {
	owner int64
	done  bool
}

func (d ownerDB) Open(string) (driver.Conn, error)           { return ownerConn{db: d}, nil }
func (c ownerConn) Prepare(string) (driver.Stmt, error)      { return ownerStmt{db: c.db}, nil }
func (ownerConn) Close() error                               { return nil }
func (ownerConn) Begin() (driver.Tx, error)                  { return nil, errors.New("no transactions") }
func (ownerStmt) Close() error                               { return nil }
func (ownerStmt) NumInput() int                              { return -1 }
func (ownerStmt) Exec([]driver.Value) (driver.Result, error) { return nil, errors.New("read only") }
func (s ownerStmt) Query(args []driver.Value) (driver.Rows, error) {
	owner, ok := s.db.owners[args[0].(int64)]
	return &ownerRows{owner: owner, done: !ok}, nil
}
func (*ownerRows) Columns() []string { return []string{"account_id"} }
func (*ownerRows) Close() error      { return nil }
func (r *ownerRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	r.done = true
	dest[0] = r.owner
	return nil
}

func TestOwnedRowKeepsAccountsApart(t *testing.T) {
	sql.Register("owner-test", ownerDB{owners: map[int64]int64{10: 1, 20: 2}})
	db, err := sql.Open("owner-test", "")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: &store.Store{DB: db}}
	cases := []struct {
		scope, id int64
		want      bool
	}{
		{1, 10, true},  // own row
		{1, 20, false}, // another account's row
		{2, 20, true},
		{2, 10, false},
		{1, 99, false}, // missing row
		{0, 10, true},  // administrator scope sees every account
		{0, 20, true},
		{0, 99, false},
	}
	for _, c := range cases {
		w := httptest.NewRecorder()
		if got := s.ownedRow(w, c.scope, ownerSite, c.id); got != c.want {
			t.Errorf("scope %d row %d: got %v, want %v", c.scope, c.id, got, c.want)
		}
		// Foreign and missing rows must look the same, so ids of other accounts leak nothing.
		if !c.want && w.Code != 404 {
			t.Errorf("scope %d row %d: status %d, want 404", c.scope, c.id, w.Code)
		}
	}
}

package main

// Importing SQL dumps with the mysql client.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// validateSQLFile rejects dump lines that start with a mysql client command (shell escape, source, system).
func validateSQLFile(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	_, err = io.Copy(io.Discard, newSQLLineCheck(file))
	return err
}

// dumpDefinerRE is the head of a line that makes a view, trigger, routine or event, as mysqldump and
// phpMyAdmin write it, up to its DEFINER. Rows stay out: a dump escapes the line breaks in them.
var dumpDefinerRE = regexp.MustCompile("^(\\s*(?:/\\*!\\d+\\s*(?:CREATE\\s*\\*/\\s*/\\*!\\d+\\s*)?|(?:/\\*!\\d+\\s*)?CREATE\\s+(?:OR\\s+REPLACE\\s+)?(?:ALGORITHM\\s*=\\s*\\w+\\s+)?))" +
	"DEFINER\\s*=\\s*(?:`[^`]*`|'[^']*'|\"[^\"]*\"|\\w+)(?:\\s*@\\s*(?:`[^`]*`|'[^']*'|\"[^\"]*\"|[\\w.%]+))?")

// sqlLineCheck passes a dump through and fails at a line that starts with a client command. It leaves
// out the DEFINER of views, triggers, routines and events: the import's user may not name another one,
// and the whole import would fail (adoptPrograms gives them to the database's user).
type sqlLineCheck struct {
	r       *bufio.Reader
	rest    []byte
	line    int
	midLine bool
}

func newSQLLineCheck(r io.Reader) *sqlLineCheck {
	return &sqlLineCheck{r: bufio.NewReaderSize(r, 1<<20)}
}

func (c *sqlLineCheck) Read(p []byte) (int, error) {
	if len(c.rest) == 0 {
		chunk, err := c.r.ReadSlice('\n') // a longer line comes in pieces
		if len(chunk) == 0 {
			return 0, err
		}
		var definer []int
		if !c.midLine {
			c.line++
			definer = dumpDefinerRE.FindSubmatchIndex(chunk[:min(len(chunk), 4096)])
			start := strings.ToLower(strings.TrimSpace(string(chunk[:min(len(chunk), 4096)])))
			if strings.HasPrefix(start, "\\!") || strings.HasPrefix(start, "\\.") {
				return 0, fmt.Errorf("SQL shell escape rejected at line %d", c.line)
			}
			if strings.HasPrefix(start, "source ") || strings.HasPrefix(start, "system ") {
				return 0, fmt.Errorf("SQL client command rejected at line %d", c.line)
			}
		}
		c.midLine = chunk[len(chunk)-1] != '\n'
		c.rest = chunk
		if m := definer; m != nil {
			c.rest = append(append([]byte{}, chunk[m[2]:m[3]]...), chunk[m[1]:]...)
		}
	}
	n := copy(p, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

// importSQLFile imports a dump using a temporary database user that only has
// privileges on the target database. The mysql client therefore cannot read
// arbitrary files or run as MariaDB root.
func importSQLFile(clock *copyClock, database, path string) error {
	if err := validateSQLFile(path); err != nil {
		return err
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return importSQL(clock, database, filepath.Base(path), file)
}

// importSQL is importSQLFile for a dump that is being read (its lines are checked here); name is for messages.
func importSQL(clock *copyClock, database, name string, dump io.Reader) error {
	s, err := serverOf(database)
	if err != nil {
		return err
	}
	if err := s.importSQL(clock, database, name, newSQLLineCheck(dump)); err != nil {
		return err
	}
	return adoptPrograms(s, database)
}

// adoptPrograms gives the views, triggers, routines and events that an import made to the user of the
// database with the most rights: they belong to the import's own user, which is gone. While nobody has
// rights yet, as in a cPanel import, they wait for the call after the users are made.
func adoptPrograms(s *dbServer, database string) error {
	grants, err := s.grants([]string{database})
	if err != nil {
		return err
	}
	if err := grantsSafe(grants); err != nil {
		return err
	}
	// Never a user who may do more than work on databases: what a dump brings would run with their rights.
	rows, err := s.query("", "SELECT DISTINCT GRANTEE FROM information_schema.USER_PRIVILEGES WHERE PRIVILEGE_TYPE<>'USAGE' OR IS_GRANTABLE='YES';")
	if err != nil {
		return err
	}
	var owner *dbGrant
	for i, g := range grants {
		if dbUserPassing(g.user) || g.user == "" || g.host == "" || g.user == "root" || s != nil && g.user == s.User ||
			slices.ContainsFunc(rows, func(r []string) bool { return r[0] == "'"+g.user+"'@'"+g.host+"'" }) {
			continue
		}
		if owner == nil || len(g.privileges) > len(owner.privileges) || len(g.privileges) == len(owner.privileges) && g.host == s.userHost() && owner.host != g.host {
			owner = &grants[i]
		}
	}
	if owner == nil {
		return nil
	}
	missing := []string{}
	// Routines first: a view that calls one cannot be read while the routine's user does not exist.
	for _, kinds := range [][]string{{"PROCEDURE", "FUNCTION", "PACKAGE", "PACKAGE BODY"}, {"VIEW", "TRIGGER", "EVENT"}} {
		all, err := dbPrograms(s, database, kinds...)
		if err != nil {
			return fmt.Errorf("the tables of %s are imported, but not all of its views, triggers, routines and events: %w", database, err)
		}
		programs := []dbProgram{}
		for _, p := range all {
			head, definer, _, rest, ok := p.definer()
			if !ok || !strings.HasPrefix(definer, "otono_imp_") {
				continue
			}
			// In one step, so that a failure or a crash loses none and a live site always has them.
			p.create = "CREATE OR REPLACE " + strings.TrimPrefix(head, "CREATE ") + sqlIdent(owner.user) + "@" + sqlIdent(owner.host) + rest
			programs = append(programs, p)
			right := "EXECUTE"
			if p.kind == "TRIGGER" || p.kind == "EVENT" {
				right = p.kind
			} else if p.kind == "VIEW" {
				right = "SELECT"
			}
			if !slices.Contains(owner.privileges, right) && !slices.Contains(missing, right) {
				missing = append(missing, right)
			}
		}
		if err := createPrograms(s, database, programs); err != nil {
			return fmt.Errorf("the tables of %s are imported, but not all of its views, triggers, routines and events: %w", database, err)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s is imported, but its views, triggers, routines and events work only when the user %s gets these rights on it: %s", database, owner.user, strings.Join(missing, ", "))
	}
	return nil
}

// importSQL reads the dump into a database of this server, wherever the registry says it is.
func (s *dbServer) importSQL(clock *copyClock, database, name string, dump io.Reader) error {
	if !detectDBAllowed(database) {
		return errors.New("invalid database name")
	}
	user := "otono_imp_" + randomAgentPassword()[:12]
	password := randomAgentPassword()
	account := "'" + user + "'@'" + s.userHost() + "'"
	if _, err := s.script("", fmt.Sprintf("CREATE USER %s IDENTIFIED BY '%s'; GRANT ALL PRIVILEGES ON %s TO %s;", account, password, grantDB(database), account)); err != nil {
		return fmt.Errorf("create import user: %w", err)
	}
	defer func() { _, _ = s.script("", "DROP USER IF EXISTS "+account+";") }()
	defaults, err := os.CreateTemp("/var/lib/otono-agent", "mysql-import-*.cnf")
	if err != nil {
		return err
	}
	defaultsPath := defaults.Name()
	defaults.Close()
	defer os.Remove(defaultsPath)
	_ = os.Chmod(defaultsPath, 0600)
	if err := os.WriteFile(defaultsPath, []byte(s.conf(user, password)), 0600); err != nil {
		return err
	}
	// --binary-mode turns off client commands such as \! (shell) anywhere in the dump; the
	// line-start check above misses them in the middle of a line. --sandbox refuses the
	// rest (source, system), and --local-infile=0 stops LOAD DATA LOCAL INFILE from reading
	// root's files (this client runs as root) into the user's table.
	cmd := exec.Command("mariadb", s.defaultsArg(defaultsPath), "--binary-mode", "--sandbox", "--local-infile=0", "--max-allowed-packet=1G", database)
	cmd.Stdin, cmd.WaitDelay = dump, 5*time.Second
	if out, err := copyCmdOutput(clock, workQuiet, cmd); err != nil {
		what := strings.TrimSpace(clientError(string(out)) + " " + err.Error())
		if strings.Contains(what, "ERROR 2006 ") || strings.Contains(what, "ERROR 1153 ") { // the server hangs up on a statement that is too large
			what += "; when the server did not restart meanwhile, a row is larger than its max_allowed_packet: raise that and try again"
		}
		return fmt.Errorf("import %s: %s", name, what)
	}
	return nil
}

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
var dumpDefinerRE = regexp.MustCompile("^(\\s*(?:/\\*!\\d+\\s*)?(?:CREATE\\s+(?:OR\\s+REPLACE\\s+)?(?:ALGORITHM\\s*=\\s*\\w+\\s+)?|CREATE\\s*\\*/\\s*/\\*!\\d+\\s*)?)" +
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
	return adoptPrograms(s, database, "")
}

// adoptPrograms gives the views, triggers, routines and events that an import made to a user of the
// database: they belong to the import's own user, which is gone. user "" is the one with the most
// rights. While nobody has rights yet, as in a cPanel import, they wait for the call after that.
func adoptPrograms(s *dbServer, database, user string) error {
	all, err := dbPrograms(s, database)
	if err != nil {
		return err
	}
	programs, drop := []dbProgram{}, "SET NAMES utf8mb4;\n"
	for _, p := range all {
		if _, definer, _, _, ok := p.definer(); ok && strings.HasPrefix(definer, "otono_imp_") {
			programs = append(programs, p)
			drop += "DROP " + p.kind + " IF EXISTS " + sqlIdent(p.name) + ";\n"
		}
	}
	if len(programs) == 0 {
		return nil
	}
	grants, err := s.grants([]string{database})
	if err != nil {
		return err
	}
	if err := grantsSafe(grants); err != nil {
		return err
	}
	var owner *dbGrant
	for i, g := range grants {
		if dbUserPassing(g.user) || user != "" && g.user != user {
			continue
		}
		if owner == nil || len(g.privileges) > len(owner.privileges) || len(g.privileges) == len(owner.privileges) && g.host == s.userHost() && owner.host != g.host {
			owner = &grants[i]
		}
	}
	if owner == nil {
		return nil
	}
	for i, p := range programs {
		head, _, _, rest, _ := p.definer()
		programs[i].create = head + sqlIdent(owner.user) + "@" + sqlIdent(owner.host) + rest
	}
	if _, err := s.script(database, drop); err != nil {
		return err
	}
	if err := createPrograms(s, database, programs); err != nil {
		return fmt.Errorf("the tables of %s are imported, but not all of its views, triggers, routines and events: %w", database, err)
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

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

// sqlLineCheck passes a dump through and fails at a line that starts with a client command.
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
		if !c.midLine {
			c.line++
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
	}
	n := copy(p, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

// importSQLFile imports a dump using a temporary database user that only has
// privileges on the target database. The mysql client therefore cannot read
// arbitrary files or run as MariaDB root.
func importSQLFile(database, path string) error {
	if err := validateSQLFile(path); err != nil {
		return err
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return importSQL(database, filepath.Base(path), file)
}

// importSQL is importSQLFile for a dump that is being read; name is for messages.
func importSQL(database, name string, dump io.Reader) error {
	if !databaseIdent(database) {
		return errors.New("invalid database name")
	}
	user := "otono_imp_" + randomAgentPassword()[:12]
	password := randomAgentPassword()
	create := exec.Command("mysql", "-uroot")
	create.Stdin = strings.NewReader(fmt.Sprintf("CREATE USER '%s'@'localhost' IDENTIFIED BY '%s'; GRANT ALL PRIVILEGES ON %s TO '%s'@'localhost';", user, password, grantDB(database), user))
	if out, err := create.CombinedOutput(); err != nil {
		return fmt.Errorf("create import user: %s", strings.TrimSpace(string(out)))
	}
	defer func() {
		drop := exec.Command("mysql", "-uroot")
		drop.Stdin = strings.NewReader(fmt.Sprintf("DROP USER IF EXISTS '%s'@'localhost'", user))
		_ = drop.Run()
	}()
	defaults, err := os.CreateTemp("/var/lib/otono-agent", "mysql-import-*.cnf")
	if err != nil {
		return err
	}
	defaultsPath := defaults.Name()
	defaults.Close()
	defer os.Remove(defaultsPath)
	_ = os.Chmod(defaultsPath, 0600)
	if err := os.WriteFile(defaultsPath, []byte("[client]\nuser="+user+"\npassword="+password+"\n"), 0600); err != nil {
		return err
	}
	// --binary-mode turns off client commands such as \! (shell) anywhere in the dump; the
	// line-start check above misses them in the middle of a line. --sandbox refuses the
	// rest (source, system), and --local-infile=0 stops LOAD DATA LOCAL INFILE from reading
	// root's files (this client runs as root) into the user's table.
	cmd := exec.Command("mysql", "--defaults-extra-file="+defaultsPath, "--binary-mode", "--sandbox", "--local-infile=0", database)
	cmd.Stdin, cmd.WaitDelay = dump, 5*time.Second
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("import %s: %s", name, strings.TrimSpace(string(out)+" "+err.Error()))
	}
	return nil
}

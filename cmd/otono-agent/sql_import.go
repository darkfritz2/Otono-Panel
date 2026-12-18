package main

// Importing SQL dumps with the mysql client.

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// validateSQLFile rejects dump lines that start with a mysql client command (shell escape, source, system).
func validateSQLFile(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "\\!") || strings.HasPrefix(line, "\\.") {
			return fmt.Errorf("SQL shell escape rejected at line %d", lineNo)
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "source ") || strings.HasPrefix(lower, "system ") {
			return fmt.Errorf("SQL client command rejected at line %d", lineNo)
		}
	}
	return scanner.Err()
}

// importSQLFile imports a dump using a temporary database user that only has
// privileges on the target database. The mysql client therefore cannot read
// arbitrary files or run as MariaDB root.
func importSQLFile(database, path string) error {
	if !databaseIdent(database) {
		return errors.New("invalid database name")
	}
	if err := validateSQLFile(path); err != nil {
		return err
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
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	// --binary-mode turns off client commands such as \! (shell) anywhere in the dump; the
	// line-start check above misses them in the middle of a line. --sandbox refuses the
	// rest (source, system), and --local-infile=0 stops LOAD DATA LOCAL INFILE from reading
	// root's files (this client runs as root) into the user's table.
	cmd := exec.Command("mysql", "--defaults-extra-file="+defaultsPath, "--binary-mode", "--sandbox", "--local-infile=0", database)
	cmd.Stdin = file
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("import %s: %s", filepath.Base(path), strings.TrimSpace(string(out)))
	}
	return nil
}

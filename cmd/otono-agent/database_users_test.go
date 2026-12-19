package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestPrivilegeList(t *testing.T) {
	all := []string{}
	for _, p := range dbPrivileges {
		all = append(all, p.name)
	}
	if got, err := privilegeList(all); err != nil || got != "ALL PRIVILEGES" {
		t.Errorf("all: %q %v", got, err)
	}
	if got, err := privilegeList([]string{"insert", "SELECT"}); err != nil || got != "SELECT, INSERT" {
		t.Errorf("two: %q %v", got, err)
	}
	for _, bad := range []string{"GRANT OPTION", "SUPER", "SELECT ON *.* TO 'x'@'%';--", ""} {
		if _, err := privilegeList([]string{"SELECT", bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestDatabaseRenameLive renames a throwaway database with every kind of object in it. It needs a
// MariaDB that root may use.
func TestDatabaseRenameLive(t *testing.T) {
	if exec.Command("mysql", "-uroot", "-e", "SELECT 1").Run() != nil {
		t.Skip("no MariaDB for root here")
	}
	const from, to, user = "zzrn_old", "zzrn_new", "zzrn_user"
	clean := "DROP DATABASE IF EXISTS zzrn_old; DROP DATABASE IF EXISTS zzrn_new; DROP USER IF EXISTS 'zzrn_user'@'localhost';"
	if _, err := localDB.script("", clean); err != nil {
		t.Fatal(err)
	}
	defer localDB.script("", clean)
	if _, err := localDB.script("", `CREATE DATABASE zzrn_old CHARACTER SET latin1; CREATE USER 'zzrn_user'@'localhost' IDENTIFIED BY 'zzrn-`+randomAgentPassword()+`';
GRANT SELECT, INSERT ON `+grantDB(from)+` TO 'zzrn_user'@'localhost';
USE zzrn_old;
CREATE TABLE parent (id INT PRIMARY KEY, n INT);
CREATE TABLE child (id INT PRIMARY KEY, p INT, FOREIGN KEY (p) REFERENCES parent(id));
CREATE TABLE my (t TEXT) ENGINE=MyISAM;
INSERT INTO parent VALUES (1,0); INSERT INTO child VALUES (1,1); INSERT INTO my VALUES ('x');
CREATE VIEW a_view AS SELECT id FROM parent;
CREATE VIEW a_first AS SELECT id FROM a_view;
DELIMITER //
CREATE TRIGGER trg BEFORE INSERT ON parent FOR EACH ROW BEGIN SET NEW.n = 7; /* it's; */ END//
CREATE PROCEDURE p1() BEGIN SELECT 'a\\\\tb'; SELECT COUNT(*) FROM parent; END//
CREATE FUNCTION f1() RETURNS INT DETERMINISTIC RETURN 5//
CREATE EVENT ev ON SCHEDULE EVERY 1 DAY DO DELETE FROM my//
`); err != nil {
		t.Fatal(err)
	}
	if _, err := databaseRename(map[string]any{"name": from, "newName": "mysql"}); err == nil {
		t.Error("renamed over a system database")
	}
	before, err := dbPrograms(localDB, from)
	if err != nil || len(before) != 6 {
		t.Fatalf("programs: %d %v", len(before), err)
	}
	result, err := databaseRename(map[string]any{"name": from, "newName": to})
	if err != nil || result["warning"] != nil {
		t.Fatalf("rename: %v %v", result, err)
	}
	after, err := dbPrograms(localDB, to)
	if err != nil || len(after) != len(before) {
		t.Fatalf("programs after: %d %v", len(after), err)
	}
	for i := range before {
		if strings.ReplaceAll(before[i].create, from, to) != after[i].create {
			t.Errorf("changed:\n%s\n%s", before[i].create, after[i].create)
		}
	}
	rows, err := localDB.query(to, "INSERT INTO parent(id) VALUES (2); SELECT n FROM parent WHERE id=2; SELECT COUNT(*) FROM a_first; SELECT COUNT(*) FROM child; SELECT @@character_set_database;")
	if err != nil || len(rows) != 4 || rows[0][0] != "7" || rows[1][0] != "2" || rows[2][0] != "1" || rows[3][0] != "latin1" {
		t.Errorf("content: %v %v", rows, err)
	}
	if left, _ := localDB.query("", "SHOW DATABASES LIKE 'zzrn\\_old';"); len(left) != 0 {
		t.Error("the old database is still there")
	}
	grants, err := localDB.grants([]string{from, to})
	if err != nil || len(grants) != 1 || grants[0].user != user || strings.Join(grants[0].privileges, ",") != "SELECT,INSERT" || strings.ReplaceAll(grants[0].pattern, "\\", "") != to {
		t.Errorf("grants: %+v %v", grants, err)
	}
	if again, err := databaseRename(map[string]any{"name": from, "newName": to}); err != nil || again["name"] != to {
		t.Errorf("second run: %v %v", again, err)
	}
	checked, err := databaseRepair(map[string]any{"name": to, "repair": true})
	if err != nil || checked["tables"] != 3 || len(checked["problems"].([]string)) != 0 {
		t.Errorf("repair: %v %v", checked, err)
	}
}

func TestMoveHomeText(t *testing.T) {
	got := moveHomeText("cd /home/shop && /home/shop/a /home/shop2 /home/shop-x\nWorkingDirectory=/home/shop", "/home/shop", "/home/new")
	if want := "cd /home/new && /home/new/a /home/shop2 /home/shop-x\nWorkingDirectory=/home/new"; got != want {
		t.Errorf("got %q", got)
	}
}

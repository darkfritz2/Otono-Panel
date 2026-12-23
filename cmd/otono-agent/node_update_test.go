package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInstallNodeBinaries(t *testing.T) {
	dir := t.TempDir()
	staged, backup, bin := filepath.Join(dir, "s"), filepath.Join(dir, "b"), filepath.Join(dir, "bin")
	write := func(folder, name, text string) {
		t.Helper()
		_ = os.MkdirAll(folder, 0700)
		if err := os.WriteFile(filepath.Join(folder, name), []byte(text), 0755); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		raw, _ := os.ReadFile(filepath.Join(bin, name))
		return string(raw)
	}
	for _, name := range []string{"otonod", "otono-agent", "otono-mailfilter"} {
		write(staged, name, "new")
	}
	write(bin, "otono-agent", "old")
	write(backup, "otono-agent", "old")
	restarts := 0
	restart := func() { restarts++ }
	undone := 0
	undo := func() { undone++ }

	state, _ := installNodeBinaries(staged, backup, bin, "1", "2", restart, func(v string) bool { return v == "2" }, undo)
	if state != "ok" || read("otono-agent") != "new" || restarts != 1 || undone != 0 {
		t.Errorf("update: %s, agent %q, %d restarts", state, read("otono-agent"), restarts)
	}
	// A node has no otonod and this one no mail filter: neither appears.
	if read("otonod") != "" || read("otono-mailfilter") != "" {
		t.Error("a program the server did not have was installed")
	}

	// The new agent does not come up: the old one is back.
	write(bin, "otono-agent", "old")
	state, message := installNodeBinaries(staged, backup, bin, "1", "2", restart, func(v string) bool { return v == "1" }, undo)
	if state != "rolled_back" || read("otono-agent") != "old" || undone != 1 {
		t.Errorf("rollback: %s (%s), agent %q", state, message, read("otono-agent"))
	}
	if state, _ := installNodeBinaries(staged, backup, bin, "1", "2", restart, func(string) bool { return false }, undo); state != "failed" {
		t.Errorf("no agent answers: %s", state)
	}

	roleFile = filepath.Join(dir, "role")
	if isNode() {
		t.Error("a server without a role file is a node")
	}
	write(dir, "role", "node\n")
	if !isNode() {
		t.Error("the role file is not read")
	}
	if _, err := panelUpdate(map[string]any{}); err == nil || err.Error() != "this server is updated by its panel" {
		t.Errorf("a panel update on a node: %v", err)
	}
}

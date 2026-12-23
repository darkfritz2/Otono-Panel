package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServerLogs(t *testing.T) {
	old := serverLogs
	defer func() { serverLogs = old }()
	dir := t.TempDir()
	path := filepath.Join(dir, "a.log")
	_ = os.WriteFile(path, []byte("one Alpha\n\ntwo beta\nthree ALPHA\xff\n"+strings.Repeat("x", serverLogLine+9)+"\n"), 0600)
	_ = os.Symlink("/etc/shadow", filepath.Join(dir, "link.log"))
	serverLogs = []serverLog{{"a", "A", []string{filepath.Join(dir, "none.log"), path}, nil}, {"gone", "Gone", []string{filepath.Join(dir, "none.log")}, nil},
		{"link", "Link", []string{filepath.Join(dir, "link.log")}, nil}}
	got, err := readServerLogs(map[string]any{"source": "a", "search": "alpha", "lines": float64(5)})
	if err != nil || fmt.Sprint(got["lines"]) != "[three ALPHA? one Alpha]" {
		t.Errorf("%v %v", got, err)
	}
	got, _ = readServerLogs(map[string]any{"source": "a", "lines": float64(2)})
	if lines := got["lines"].([]string); len(lines) != 2 || len(lines[0]) > serverLogLine+5 || lines[1] != "three ALPHA?" {
		t.Errorf("%d lines", len(lines))
	}
	if got, err := readServerLogs(map[string]any{}); err != nil || len(got["sources"].([]map[string]any)) != 1 || got["lines"] != nil {
		t.Errorf("the list: %v %v", got, err)
	}
	for _, payload := range []map[string]any{{"source": "gone"}, {"source": "link"}, {"source": "../etc/shadow"}, {"source": "a", "search": "a\nb"}} {
		if _, err := readServerLogs(payload); err == nil {
			t.Errorf("%v was read", payload)
		}
	}
}

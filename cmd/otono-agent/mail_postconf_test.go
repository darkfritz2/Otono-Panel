package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPostconfSet: settings that main.cf has are not written again, the others go in one call.
func TestPostconfSet(t *testing.T) {
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	tool := "#!/bin/sh\n[ \"$1\" = -e ] && { printf '%s\\n' \"$*\" >> " + calls + "; exit $REFUSE; }\necho 'inet_interfaces = localhost'\necho 'relay_domains = texthash:/etc/x, texthash:/etc/y=z'\necho 'content_filter ='\n"
	if err := os.WriteFile(filepath.Join(dir, "postconf"), []byte(tool), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("REFUSE", "0")
	wrote := func() string {
		raw, _ := os.ReadFile(calls)
		_ = os.Remove(calls)
		return strings.TrimSpace(string(raw))
	}
	same := [][2]string{{"inet_interfaces", "localhost"}, {"relay_domains", "texthash:/etc/x, texthash:/etc/y=z"}, {"content_filter", ""}}
	if _, err := postconfSet(same...); err != nil || wrote() != "" {
		t.Errorf("settings that hold were written again (%v)", err)
	}
	previous, err := postconfSet(append(same, [2]string{"inet_interfaces", "all"}, [2]string{"not_printed", "1"})...)
	if got := wrote(); err != nil || got != "-e inet_interfaces=all not_printed=1" {
		t.Errorf("wrote %q (%v)", got, err)
	}
	if previous["inet_interfaces"] != "localhost" {
		t.Errorf("before: %v", previous)
	}
	t.Setenv("REFUSE", "1")
	if _, err := postconfSet([2]string{"content_filter", "x"}); err == nil {
		t.Error("a refused setting is no error")
	}
}

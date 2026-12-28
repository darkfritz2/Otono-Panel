package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A query for "every server for accounts" leaves out one that was replaced as lost: it is held
// back and takes no command (docs/REMOTE_NODES.md). A new query written without that is found here.
func TestNodeQueriesSkipReplaced(t *testing.T) {
	for _, root := range []string{"..", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for i, line := range strings.Split(string(raw), "\n") {
				if strings.Contains(line, "FROM nodes") && strings.Contains(line, "status<>'joining' AND role<>'dns'") && !strings.Contains(line, "replaced_by IS NULL") {
					t.Errorf("%s:%d asks every server, also a replaced one", path, i+1)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

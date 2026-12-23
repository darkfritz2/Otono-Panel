package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

// A chunk whose answer was lost is sent again: it is taken as written, once. Anything else at a
// place already written ends the upload, as before.
func TestUploadChunkTwice(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root: the folder must be root's")
	}
	dir := t.TempDir()
	old := migrationDirs
	migrationDirs = []string{dir, dir}
	defer func() { migrationDirs = old }()
	send := func(offset int, data string) (map[string]any, error) {
		return migrationUploadChunk(map[string]any{"name": "zz.tar.gz", "offset": float64(offset), "data": base64.StdEncoding.EncodeToString([]byte(data))})
	}
	part := filepath.Join(dir, ".upload-zz.tar.gz.part")
	for i, step := range []struct {
		offset int
		data   string
	}{{0, "aaaa"}, {4, "bbbb"}, {4, "bbbb"}, {8, "cc"}, {8, "cc"}} {
		if _, err := send(step.offset, step.data); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}
	if raw, _ := os.ReadFile(part); string(raw) != "aaaabbbbcc" {
		t.Fatalf("the file holds %q", raw)
	}
	if _, err := send(8, "xx"); err == nil {
		t.Error("another chunk at a place already written was accepted")
	}
	if _, err := os.Stat(part); err == nil {
		t.Error("the partial file stayed after a chunk that does not fit")
	}
}

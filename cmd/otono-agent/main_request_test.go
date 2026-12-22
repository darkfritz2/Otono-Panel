package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A whole file chunk must fit in one request: past the limit the agent hangs up without a word.
func TestRequestHoldsAFileChunk(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	go handle(server)
	raw, _ := json.Marshal(map[string]any{"op": "zz.none", "payload": map[string]any{"data": base64.StdEncoding.EncodeToString(make([]byte, fileChunkSize))}})
	go func() { _, _ = client.Write(append(raw, '\n')) }()
	answer, err := bufio.NewReader(client).ReadString('\n')
	if err != nil || !strings.Contains(answer, "zz.none") {
		t.Fatalf("answer %q, %v", answer, err)
	}
}

// The panel copies an archive between servers with these two operations (worker copyArchive).
func TestArchiveCopyThroughTheSocket(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("archives must be root's")
	}
	old := migrationDirs
	defer func() { migrationDirs = old }()
	migrationDirs = []string{filepath.Join(t.TempDir(), "home"), filepath.Join(t.TempDir(), "own")}
	for _, dir := range migrationDirs {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	content := bytes.Repeat([]byte("0123456789abcdef!"), 100_000) // 1.7 MB: more than one part
	source := filepath.Join(migrationDirs[0], "cpmove-zzcopy.tar.gz")
	if err := os.WriteFile(source, content, 0600); err != nil {
		t.Fatal(err)
	}
	call := func(op string, payload map[string]any) map[string]any {
		t.Helper()
		client, server := net.Pipe()
		defer client.Close()
		go handle(server)
		raw, _ := json.Marshal(map[string]any{"op": op, "payload": payload})
		go func() { _, _ = client.Write(append(raw, '\n')) }()
		var answer struct {
			Result map[string]any
			Error  string
		}
		if err := json.NewDecoder(client).Decode(&answer); err != nil || answer.Error != "" {
			t.Fatalf("%s: %v %s", op, err, answer.Error)
		}
		return answer.Result
	}
	name := "fetched-cpmove-zzcopy-20261222T100000Z.tar.gz"
	for offset := 0; offset < len(content); {
		part := call("backup.read", map[string]any{"path": source, "offset": offset, "limit": 512 << 10})
		if part["size"] != float64(len(content)) {
			t.Fatalf("size %v", part["size"])
		}
		call("migration.upload.chunk", map[string]any{"name": name, "data": part["data"], "offset": offset})
		offset += int(part["read"].(float64))
	}
	path, _ := call("migration.upload.chunk", map[string]any{"name": name, "done": true})["archivePath"].(string)
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, content) {
		t.Errorf("the copy %q differs: %d of %d bytes, %v", path, len(got), len(content), err)
	}
}

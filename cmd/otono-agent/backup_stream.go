package main

// Reading backup archives in chunks for a download, and removing partial archives
// afterwards.

import (
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// backupRead returns up to 1 MiB of a backup file from offset.
func backupRead(payload map[string]any) (map[string]any, error) {
	path := filepath.Clean(str(payload, "path"))
	if !strings.HasPrefix(path, "/var/backups/otono/") || strings.Contains(path, "..") {
		// Or an archive a restore on another server needs.
		if _, err := migrationArchivePath(path); err != nil {
			return nil, errors.New("invalid backup path")
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("invalid backup file")
	}
	offset := intValue(payload, "offset", 0)
	limit := intValue(payload, "limit", 1<<20)
	if offset < 0 || limit <= 0 || limit > 1<<20 {
		return nil, errors.New("invalid range")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if _, err := file.Seek(int64(offset), io.SeekStart); err != nil {
		return nil, err
	}
	buf := make([]byte, limit)
	n, err := io.ReadFull(file, buf)
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return nil, err
	}
	buf = buf[:n]
	return map[string]any{"data": base64.StdEncoding.EncodeToString(buf), "size": info.Size(), "offset": offset, "read": n}, nil
}

// backupRemove deletes one file under /var/backups/otono/partials.
func backupRemove(payload map[string]any) (map[string]any, error) {
	path := filepath.Clean(str(payload, "path"))
	if !strings.HasPrefix(path, "/var/backups/otono/partials/") || strings.Contains(path, "..") {
		return nil, errors.New("invalid partial path")
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return map[string]any{"removed": true}, nil
}

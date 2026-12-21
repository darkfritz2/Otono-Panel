package main

// Chunked upload and download for the file manager: at most 1 MiB per agent call, so a
// large file never sits in memory whole.

import (
	"encoding/base64"
	"errors"
	"io"

	"golang.org/x/sys/unix"
)

const fileChunkSize = 1 << 20

// fileUploadChunk writes one chunk at offset. Offset 0 starts a new upload and truncates
// the old file. Root opens the file through openSafe and hands it to the account user.
func fileUploadChunk(payload map[string]any) (map[string]any, error) {
	home, abs, uid, gid, err := fileSafe(payload)
	if err != nil {
		return nil, err
	}
	if abs == home {
		return nil, errors.New("cannot overwrite account home")
	}
	raw, err := base64.StdEncoding.DecodeString(str(payload, "data"))
	if err != nil {
		return nil, errors.New("invalid chunk encoding")
	}
	offset := intValue(payload, "offset", 0)
	if offset < 0 || len(raw) > fileChunkSize {
		return nil, errors.New("invalid chunk")
	}
	// Root writes the chunk, so no quota stops it: keep 1 GiB free for MariaDB, mail and logs.
	var fs unix.Statfs_t
	if unix.Statfs(home, &fs) == nil && fs.Bavail*uint64(fs.Bsize) < 1<<30 {
		return nil, errors.New("the server's disk is almost full: upload refused")
	}
	if err := mkdirOwned(str(payload, "username"), home, filePathDir(abs)); err != nil {
		return nil, err
	}
	// O_NONBLOCK: a FIFO the user planted at this path must not block the agent.
	flags := unix.O_CREAT | unix.O_WRONLY | unix.O_NONBLOCK
	if offset == 0 {
		flags |= unix.O_TRUNC
	} // a new upload replaces the whole old file
	file, err := openSafe(abs, flags, 0644)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if err := file.Chown(uid, gid); err != nil {
		return nil, err
	}
	if offset == 0 {
		if err := file.Chmod(0644); err != nil {
			return nil, err
		}
	} // later chunks keep the mode
	if _, err := file.Seek(int64(offset), io.SeekStart); err != nil {
		return nil, err
	}
	if _, err := file.Write(raw); err != nil {
		return nil, err
	}
	return map[string]any{"written": len(raw), "offset": offset + len(raw)}, nil
}

// fileDownloadChunk returns up to limit bytes from offset, plus the file size.
func fileDownloadChunk(payload map[string]any) (map[string]any, error) {
	_, abs, _, _, err := fileSafe(payload)
	if err != nil {
		return nil, err
	}
	offset := intValue(payload, "offset", 0)
	limit := intValue(payload, "limit", fileChunkSize)
	if offset < 0 || limit <= 0 || limit > fileChunkSize {
		return nil, errors.New("invalid range")
	}
	file, info, err := openRegular(abs)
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

// filePathDir returns the folder part of a slash path, without cleaning it.
func filePathDir(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			if i == 0 {
				return "/"
			}
			return path[:i]
		}
	}
	return "."
}

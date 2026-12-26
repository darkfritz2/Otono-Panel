package main

// The mail log and its rotated files as one stream, for delivery tracking.

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	mailLogPath = "/var/log/maillog"
	// shortcut: at most 64 MB of log lines are read, the newest of the time asked for; keep an index
	// when a server writes more than that in a week.
	mailLogMax  = 64 << 20
	mailLogDays = 7 // without a start date
)

// mailLogMu: one search at a time, each holds its lines in memory.
var mailLogMu sync.Mutex

type mailLogFile struct {
	path string
	last time.Time // of its last line: a rotated file is not written again
}

// mailLogFiles lists path and what logrotate made of it (path-20261220, path-20261220.gz), oldest first.
func mailLogFiles(path string) []mailLogFile {
	names, _ := filepath.Glob(path + "-[0-9]*")
	sort.Strings(names)
	files := []mailLogFile{}
	for _, name := range append(names, path) {
		if info, err := os.Lstat(name); err == nil && info.Mode().IsRegular() {
			files = append(files, mailLogFile{name, info.ModTime()})
		}
	}
	return files
}

// mailLogEach hands the lines logged from from until to to each, oldest first. early: a line of the days
// before the time asked for, where a mail that waited in the queue began (Postfix gives up after five).
func mailLogEach(files []mailLogFile, from, to, now time.Time, each func(line []byte, early bool) error) error {
	begin := from.AddDate(0, 0, -5)
	for i, f := range files {
		if f.last.Before(begin) || i > 0 && files[i-1].last.After(to) {
			continue
		}
		if err := mailLogFileEach(f.path, begin, from, to, now, each); err != nil {
			return fmt.Errorf("%s: %w", f.path, err)
		}
	}
	return nil
}

func mailLogFileEach(path string, begin, from, to, now time.Time, each func([]byte, bool) error) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	var packed io.Reader = file
	if strings.HasSuffix(path, ".gz") {
		if packed, err = gzip.NewReader(file); err != nil {
			return err
		}
	}
	lines := bufio.NewReaderSize(packed, 256<<10)
	second, wanted, early := "", false, false // most lines share their second with the one before
	for start := true; ; {
		line, err := lines.ReadSlice('\n')
		if start && len(line) >= 19 && string(line[:19]) != second {
			if at, _, _, ok := splitSyslog(strings.TrimRight(string(line), "\r\n"), now); ok {
				second, wanted, early = string(line[:19]), !at.Before(begin) && at.Before(to), at.Before(from)
			}
		}
		if wanted && len(line) > 0 {
			if err := each(line, early); err != nil {
				return err
			}
		}
		if err == io.EOF {
			return nil
		}
		if start = err == nil; err != nil && err != bufio.ErrBufferFull {
			return err
		}
	}
}

// mailLogOpen returns the lines of a time, the newest max bytes of them. cut: some of that time are left out.
func mailLogOpen(files []mailLogFile, from, to, now time.Time, max int64) (r io.Reader, cut bool, done func(), err error) {
	var all, asked int64
	if err := mailLogEach(files, from, to, now, func(line []byte, early bool) error {
		all += int64(len(line))
		if !early {
			asked += int64(len(line))
		}
		return nil
	}); err != nil {
		return nil, false, nil, err
	}
	pr, pw := io.Pipe()
	go func() {
		out, skip := bufio.NewWriterSize(pw, 256<<10), all-max
		err := mailLogEach(files, from, to, now, func(line []byte, _ bool) error {
			if skip > 0 {
				skip -= int64(len(line))
				return nil
			}
			_, err := out.Write(line)
			return err
		})
		if err == nil {
			err = out.Flush()
		}
		_ = pw.CloseWithError(err)
	}()
	return pr, asked > max, func() { _ = pr.Close() }, nil
}

// mailLogStart is the time of the oldest line that is still there.
func mailLogStart(files []mailLogFile, now time.Time) time.Time {
	for _, f := range files {
		file, err := os.Open(f.path)
		if err != nil {
			continue
		}
		var lines io.Reader = file
		if strings.HasSuffix(f.path, ".gz") {
			if lines, err = gzip.NewReader(file); err != nil {
				file.Close()
				continue
			}
		}
		line, _ := bufio.NewReader(lines).ReadString('\n')
		file.Close()
		if at, _, _, ok := splitSyslog(strings.TrimSpace(line), now); ok {
			return at
		}
	}
	return time.Time{}
}

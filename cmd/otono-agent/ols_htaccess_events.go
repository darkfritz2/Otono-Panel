package main

// Kernel events for the .htaccess watch (ols_htaccess.go): one fanotify mark per filesystem that holds
// sites, so the document roots are walked only after something named .htaccess changed there.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// htaccessMask: files made, written, renamed, removed or given other rights; ONDIR for folders, which
// can bring or take an .htaccess with them.
const htaccessMask = unix.FAN_CREATE | unix.FAN_CLOSE_WRITE | unix.FAN_MOVED_TO | unix.FAN_MOVED_FROM |
	unix.FAN_DELETE | unix.FAN_ATTRIB | unix.FAN_ONDIR

type htaccessEvents struct {
	file    *os.File
	changed atomic.Bool // something to look at since the last walk
	dead    atomic.Bool // no more events: walk on every tick
}

// newHtaccessEvents opens the event queue. It fails on a kernel or in a container without fanotify.
func newHtaccessEvents() (*htaccessEvents, error) {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_REPORT_DFID_NAME|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK, unix.O_RDONLY)
	if err != nil {
		return nil, err
	}
	e := &htaccessEvents{file: os.NewFile(uintptr(fd), "fanotify")}
	go e.read()
	return e, nil
}

// watch marks the filesystem of dir; marking it again changes nothing.
func (e *htaccessEvents) watch(dir string) error {
	raw, err := e.file.SyscallConn()
	if err != nil {
		return err
	}
	var markErr error
	if err := raw.Control(func(fd uintptr) {
		markErr = unix.FanotifyMark(int(fd), unix.FAN_MARK_ADD|unix.FAN_MARK_FILESYSTEM, htaccessMask, unix.AT_FDCWD, dir)
	}); err != nil {
		return err
	}
	return markErr
}

func (e *htaccessEvents) read() {
	buf := make([]byte, 64<<10)
	for {
		n, err := e.file.Read(buf)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n <= 0 {
			e.dead.Store(true)
			return
		}
		if htaccessEvent(buf[:n]) {
			e.changed.Store(true)
		}
	}
}

func (e *htaccessEvents) close() { _ = e.file.Close() }

// htaccessEvent says whether one read of the queue holds an event worth a walk: a file named
// .htaccess, a folder renamed or moved, or a queue that overflowed.
func htaccessEvent(buf []byte) bool {
	const metaLen = 24 // struct fanotify_event_metadata
	for len(buf) >= metaLen {
		size := int(binary.NativeEndian.Uint32(buf))
		if size < metaLen || size > len(buf) {
			return true // not understood: look
		}
		mask := binary.NativeEndian.Uint64(buf[8:])
		if mask&unix.FAN_Q_OVERFLOW != 0 || mask&unix.FAN_ONDIR != 0 && mask&(unix.FAN_MOVED_TO|unix.FAN_MOVED_FROM) != 0 {
			return true
		}
		if htaccessEventName(buf[metaLen:size]) == ".htaccess" {
			return true
		}
		buf = buf[size:]
	}
	return false
}

// htaccessEventName reads the file name from an event's FAN_EVENT_INFO_TYPE_DFID_NAME record: a header
// (type, padding, length), the filesystem id, the folder's file handle (its size, type, bytes), the name.
func htaccessEventName(info []byte) string {
	for len(info) >= 4 {
		size := int(binary.NativeEndian.Uint16(info[2:]))
		if size < 4 || size > len(info) {
			return ""
		}
		if info[0] == unix.FAN_EVENT_INFO_TYPE_DFID_NAME && size >= 20 {
			name := 20 + int(binary.NativeEndian.Uint32(info[12:]))
			if name < 20 || name > size {
				return ""
			}
			text, _, _ := bytes.Cut(info[name:size], []byte{0})
			return string(text)
		}
		info = info[size:]
	}
	return ""
}

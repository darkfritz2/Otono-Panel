package main

import (
	"os"
	"syscall"
)

// statOwner returns the uid and gid recorded in a FileInfo.
func statOwner(info os.FileInfo) (int, int, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

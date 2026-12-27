package main

// Operations the server's owner has taken away from the panel. The agent trusts otonod, so a
// takeover of otonod is a takeover of root. This list narrows that: only root can write
// /etc/otono, and an operation named there is refused whatever the panel asks.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const denyOpsFile = "/etc/otono/agent-deny"

// opDenied returns an error when op is listed in the file at path: one operation per line,
// "#" starts a comment, a trailing "*" matches the rest ("pty.*"). A list that cannot be read
// or that others can write refuses everything: it must not be possible to switch it off.
func opDenied(path, op string) error {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); !info.Mode().IsRegular() || !ok || int(st.Uid) != os.Geteuid() || info.Mode().Perm()&0022 != 0 {
			err = fmt.Errorf("must be a file only root can write")
		}
	}
	// The folder too: whoever can write it can replace or remove the list.
	if err == nil {
		rootOnly := false
		if dir, dirErr := os.Lstat(filepath.Dir(path)); dirErr == nil {
			st, ok := dir.Sys().(*syscall.Stat_t)
			rootOnly = dir.IsDir() && ok && int(st.Uid) == os.Geteuid() && dir.Mode().Perm()&0022 == 0
		}
		if !rootOnly {
			err = fmt.Errorf("its folder must be one only root can write")
		}
	}
	var raw []byte
	if err == nil {
		raw, err = os.ReadFile(path)
	}
	if err != nil {
		return fmt.Errorf("%s: %w; every operation is refused until it is fixed", path, err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		prefix, wild := strings.CutSuffix(line, "*")
		// "account.terminate" turns off its keep-the-home variant too.
		if line != "" && (line == op || line == strings.TrimSuffix(op, ".keephome") || wild && strings.HasPrefix(op, prefix)) {
			return fmt.Errorf("operation %s is turned off on this server (%s)", op, path)
		}
	}
	return nil
}

package main

// Convert Addon Domain to Account, the checks and the final mail pass (worker convert.go,
// docs/ACCOUNT_TOOLS.md):
//
//   - account.convert.verify compares a copy with its source: every file, folder and link of
//     the source is in the copy, files with the same size; mail by message (the name before
//     ":2,"), whatever its flags or new/cur. One way only: the copy may hold more (mail that
//     arrived after the switch, a retry's leftovers). Each side is listed by its own user.
//   - account.convert.mailsync is the final mail pass after the Dovecot switch: messages and
//     folders the copy lacks are added, and a message whose flags changed in the source
//     since the first copy takes the source's name, unless the user changed it in the new
//     account after the switch (its ctime is newer); a message gone from the source since
//     (moved to another folder, deleted) goes from the copy on the same condition.
//   - account.convert.venv points moved Python virtual environments at their new folder.
//   - account.convert.dbcheck confirms the moving databases and users still exist.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// convertEntry is one entry of a listed tree; p is relative to the listed folder.
type convertEntry struct {
	typ          byte // 'f' file, 'd' folder, 'l' link
	size         int64
	mtime, ctime float64
	p            string
}

// convertList lists dir as the account user (root reads nothing in the home) and calls fn
// for each entry, in find's order: a folder before what it holds.
func convertList(side convertSide, dir string, fn func(convertEntry)) error {
	pr, pw := io.Pipe()
	errOut := &cappedBuffer{limit: 4096}
	done := make(chan error, 1)
	go func() {
		err := userRunIO(side.user, side.home, 2*time.Hour, nil, nil, pw, errOut, "find", "-H", dir, "-mindepth", "1", // -H: the start folder may be a link, as tar -C follows it
			"(", "-type", "d", "-printf", `d\t0\t%T@\t%C@\t%P\0`, ")", "-o",
			"(", "-type", "f", "-printf", `f\t%s\t%T@\t%C@\t%P\0`, ")", "-o",
			"(", "-type", "l", "-printf", `l\t0\t%T@\t%C@\t%P\0`, ")")
		_ = pw.Close()
		done <- err
	}()
	r := bufio.NewReaderSize(pr, 64<<10)
	var parseErr error
	for {
		rec, err := r.ReadString(0)
		if err != nil {
			break // EOF: the writer closed; its error comes below
		}
		parts := strings.SplitN(strings.TrimSuffix(rec, "\x00"), "\t", 5)
		if len(parts) != 5 || len(parts[0]) != 1 {
			parseErr = errors.New("unexpected listing")
			continue
		}
		e := convertEntry{typ: parts[0][0], p: parts[4]}
		e.size, _ = strconv.ParseInt(parts[1], 10, 64)
		e.mtime, _ = strconv.ParseFloat(parts[2], 64)
		e.ctime, _ = strconv.ParseFloat(parts[3], 64)
		fn(e)
	}
	_ = pr.Close()
	if err := <-done; err != nil {
		return fmt.Errorf("list %s: %s", filepath.Base(dir), lastLines(errOut.String(), 2))
	}
	return parseErr
}

// convertMailKey sorts a maildir entry: a message is "<folder>\x00<name before :2,>" (new/ and
// cur/ alike, so flags and reading do not matter); skip is true for tmp/ and Dovecot's own
// index, list and lock files, which each side writes for itself.
func convertMailKey(e convertEntry) (key string, msg, skip bool) {
	dir, base := path.Split(e.p)
	dir = strings.TrimSuffix(dir, "/")
	parent := path.Base(dir)
	if parent == "tmp" || (e.typ != 'd' && (strings.HasPrefix(base, "dovecot.") || base == "dovecot-uidlist" || strings.HasSuffix(base, ".lock"))) {
		return "", false, true
	}
	if e.typ == 'f' && (parent == "new" || parent == "cur") && dir != "" {
		name, _, _ := strings.Cut(base, ":2,")
		return path.Dir(dir) + "\x00" + name, true, false
	}
	return e.p, false, false
}

// convertLock waits for the target account's copy in flight (a retried job) and takes it.
func convertLock(user string) (func(), error) {
	for deadline := time.Now().Add(6 * time.Hour); ; time.Sleep(5 * time.Second) {
		if _, busy := convertCopying.LoadOrStore(user, true); !busy {
			return func() { convertCopying.Delete(user) }, nil
		}
		if time.Now().After(deadline) {
			return nil, errors.New("a copy into this account is still running")
		}
	}
}

// convertPaths checks the payload's sides and paths as account.convert.copy does.
func convertPaths(payload map[string]any) (from, to convertSide, kind, fromAbs, toAbs string, err error) {
	if from, to, err = convertSides(payload); err != nil {
		return
	}
	kind = str(payload, "kind")
	if kind != "web" && kind != "mail" {
		err = errors.New("invalid copy kind")
		return
	}
	fromRel, toRel := str(payload, "fromPath"), str(payload, "toPath")
	if err = convertRel(fromRel, kind, true); err != nil {
		return
	}
	if err = convertRel(toRel, kind, false); err != nil {
		return
	}
	if kind == "mail" && fromRel != toRel {
		err = errors.New("mail keeps its path")
		return
	}
	return from, to, kind, filepath.Join(from.home, fromRel), filepath.Join(to.home, toRel), nil
}

func floatValue(payload map[string]any, key string) float64 {
	v, _ := payload[key].(float64)
	return v
}

func accountConvertVerify(payload map[string]any) (map[string]any, error) {
	from, to, kind, fromAbs, toAbs, err := convertPaths(payload)
	if err != nil {
		return nil, err
	}
	since := floatValue(payload, "since") // 0: every entry counts
	unlock, err := convertLock(to.user)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if absent, err := convertMissing(from, fromAbs); err != nil {
		return nil, err
	} else if absent {
		if kind == "web" {
			return nil, fmt.Errorf("%s is not a folder", filepath.Base(fromAbs))
		}
		// No mailbox of the domain in the home, or moved aside by an earlier, checked run.
		return map[string]any{"ok": true, "absent": true}, nil
	}
	if absent, err := convertMissing(to, toAbs); err != nil {
		return nil, err
	} else if absent {
		return map[string]any{"ok": false, "missing": 1, "sample": []string{"(the copy's folder)"}}, nil
	}
	// The copy's side in memory (key to size, -1 for a folder or link), the source streamed.
	target := map[string]int64{}
	types := map[string]byte{}
	if err := convertList(to, toAbs, func(e convertEntry) {
		key := e.p
		if kind == "mail" {
			var skip bool
			if key, _, skip = convertMailKey(e); skip {
				return
			}
		}
		target[key] = e.size
		types[key] = e.typ
	}); err != nil {
		return nil, err
	}
	missing, checked := 0, 0
	sample := []string{}
	if err := convertList(from, fromAbs, func(e convertEntry) {
		// ctime, not mtime: the user can set mtime (touch -d) but not ctime; reading a file
		// changes neither.
		if since > 0 && e.ctime >= since {
			return // changed after the copy began: the documented limit, not a broken copy
		}
		key, msg := e.p, false
		if kind == "mail" {
			var skip bool
			if key, msg, skip = convertMailKey(e); skip {
				return
			}
		}
		checked++
		typ, ok := types[key]
		// Mail other than messages (subscriptions, keywords) may change: there only presence.
		if ok && typ == e.typ && (e.typ != 'f' || (kind == "mail" && !msg) || target[key] == e.size) {
			return
		}
		missing++
		if len(sample) < 5 {
			sample = append(sample, truncateRunes(e.p, 200))
		}
	}); err != nil {
		return nil, err
	}
	return map[string]any{"ok": missing == 0, "missing": missing, "checked": checked, "sample": sample}, nil
}

func truncateRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "..."
	}
	return s
}

func accountConvertMailSync(payload map[string]any) (map[string]any, error) {
	from, to, kind, fromAbs, toAbs, err := convertPaths(payload)
	if err != nil {
		return nil, err
	}
	if kind != "mail" {
		return nil, errors.New("the final pass is for mail")
	}
	// The node's time of the Dovecot switch; 0 (unknown, a retry) only adds what is missing:
	// without it no copy's message can be told from one the user changed or received since.
	since := floatValue(payload, "since")
	unlock, err := convertLock(to.user)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if absent, err := convertMissing(from, fromAbs); err != nil {
		return nil, err
	} else if absent {
		return map[string]any{"copied": 0, "renamed": 0}, nil
	}
	// A mailbox made after the first copy found no mail folder: the copy has none either.
	o, err := mailOwnerFrom(map[string]any{"username": to.user, "homeDir": to.home})
	if err != nil || o == nil {
		return nil, errors.New("invalid mail owner")
	}
	if err := mailHomeMkdir(o, toAbs); err != nil {
		return nil, err
	}
	type held struct {
		p     string
		ctime float64
	}
	msgs := map[string]held{}
	paths := map[string]bool{}
	if err := convertList(to, toAbs, func(e convertEntry) {
		paths[e.p] = true
		if key, msg, _ := convertMailKey(e); msg {
			msgs[key] = held{e.p, e.ctime}
		}
	}); err != nil {
		return nil, err
	}
	add, renames := []string{}, []string{}
	copied := 0
	sourceMsgs := map[string]bool{}
	if err := convertList(from, fromAbs, func(e convertEntry) {
		key, msg, skip := convertMailKey(e)
		if skip && e.typ != 'd' {
			return
		}
		if !msg {
			if !paths[e.p] {
				add = append(add, e.p) // a new folder (with its tmp/), subscriptions, keywords, a link
				if e.typ == 'd' {
					copied++
				}
			}
			return
		}
		sourceMsgs[key] = true
		t, ok := msgs[key]
		switch {
		case !ok:
			add = append(add, e.p)
			copied++
		case since > 0 && t.p != e.p && t.ctime < since && !paths[e.p]:
			// Flags or new/cur changed in the source before the switch; the copy's file is
			// untouched since (a rename would have changed its ctime).
			renames = append(renames, t.p, e.p)
		}
	}); err != nil {
		return nil, err
	}
	// A message gone from the source since the first copy (moved to another folder, deleted)
	// goes from the copy too, unless the copy's file changed after the switch: it would be
	// a duplicate of the moved one, or mail the user had already deleted.
	drops := []string{}
	for key, t := range msgs {
		if since > 0 && !sourceMsgs[key] && t.ctime < since {
			drops = append(drops, t.p)
		}
	}
	if len(drops) > 0 {
		script := `cd -- "$1" || exit 1; while IFS= read -r -d '' a; do rm -f -- "$a" || exit 1; done`
		out := &cappedBuffer{limit: 4096}
		if err := userRunIO(to.user, to.home, time.Hour, nil, strings.NewReader(strings.Join(drops, "\x00")+"\x00"), out, out, "bash", "-c", script, "drop", toAbs); err != nil {
			return nil, fmt.Errorf("remove: %s", lastLines(out.String(), 2))
		}
	}
	if len(renames) > 0 {
		// As the new user, inside its own maildir; an existing name is never replaced.
		script := `cd -- "$1" || exit 1; while IFS= read -r -d '' a && IFS= read -r -d '' b; do [ -e "$b" ] || [ ! -e "$a" ] || mv -T -- "$a" "$b" || exit 1; done` // gone meanwhile: Dovecot renamed it
		out := &cappedBuffer{limit: 4096}
		if err := userRunIO(to.user, to.home, time.Hour, nil, strings.NewReader(strings.Join(renames, "\x00")+"\x00"), out, out, "bash", "-c", script, "rename", toAbs); err != nil {
			return nil, fmt.Errorf("rename: %s", lastLines(out.String(), 2))
		}
	}
	if len(add) > 0 {
		if err := convertTar(from, to, fromAbs, toAbs, "mail", add); err != nil {
			return nil, err
		}
	}
	return map[string]any{"copied": copied, "renamed": len(renames) / 2, "removed": len(drops)}, nil
}

// convertVenvPathRE: a virtual environment's folder goes into a sed expression.
var convertVenvPathRE = regexp.MustCompile(`^[A-Za-z0-9._@+-]+(/[A-Za-z0-9._@+-]+)*$`)

// accountConvertVenv rewrites the old absolute path of each Python virtual environment in a
// moved app (pyvenv.cfg up to three folders down) to the new one, in the environment's
// bin/ scripts only (shebangs, activate), as the new user.
func accountConvertVenv(payload map[string]any) (map[string]any, error) {
	from, to, err := convertSides(payload)
	if err != nil {
		return nil, err
	}
	raw, _ := payload["apps"].([]any)
	fixed := 0
	for _, x := range raw {
		app, _ := x.(map[string]any)
		fromRel, toRel := str(app, "from"), str(app, "to")
		if convertRel(fromRel, "web", false) != nil || convertRel(toRel, "web", false) != nil {
			return nil, errors.New("invalid app folder")
		}
		toAbs := filepath.Join(to.home, toRel)
		out := &cappedBuffer{limit: 1 << 20}
		if err := userRunIO(to.user, to.home, 5*time.Minute, nil, nil, out, io.Discard, "find", toAbs, "-maxdepth", "4", "-name", "pyvenv.cfg", "-type", "f", "-printf", `%h\0`); err != nil {
			continue // no folder (yet): nothing to point
		}
		for _, dir := range strings.Split(strings.TrimSuffix(out.String(), "\x00"), "\x00") {
			sub := strings.TrimPrefix(strings.TrimPrefix(dir, toAbs), "/")
			if dir == "" || !strings.HasPrefix(dir, toAbs) || (sub != "" && !convertVenvPathRE.MatchString(sub)) {
				continue
			}
			oldVenv := filepath.Join(from.home, fromRel, sub)
			newVenv := filepath.Join(toAbs, sub)
			// Both paths are plain names (checked): only "." needs escaping in the pattern.
			pattern := strings.ReplaceAll(oldVenv, ".", `\.`)
			script := `cd -- "$1/bin" 2>/dev/null || exit 0; for f in *; do { [ -f "$f" ] && [ ! -L "$f" ]; } || continue; grep -qF -- "$2" "$f" 2>/dev/null || continue; sed -i "s|$3|$4|g" -- "$f" || exit 1; done`
			if o, err := userRun(to.user, to.home, 5*time.Minute, "", nil, "sh", "-c", script, "venv", newVenv, oldVenv, pattern, newVenv); err != nil {
				return nil, fmt.Errorf("python environment %s: %s", sub, lastLines(o, 2))
			}
			fixed++
		}
	}
	return map[string]any{"fixed": fixed}, nil
}

// accountConvertDBCheck reports which of the databases and users do not exist.
func accountConvertDBCheck(payload map[string]any) (map[string]any, error) {
	raw, _ := payload["databases"].([]any)
	var myDBs, myUsers, pgDBs, pgUsers []string
	for _, x := range raw {
		db, _ := x.(map[string]any)
		name, user, engine := str(db, "name"), str(db, "username"), str(db, "engine")
		if !databaseIdent(name) || (user != "" && !databaseIdent(user)) {
			return nil, errors.New("invalid database name")
		}
		if engine == "postgres" || engine == "postgresql" {
			pgDBs = append(pgDBs, name)
			if user != "" {
				pgUsers = append(pgUsers, user)
			}
		} else {
			myDBs = append(myDBs, name)
			if user != "" {
				myUsers = append(myUsers, user)
			}
		}
	}
	missing := []string{}
	check := func(label string, names []string, cmd func(list string) *exec.Cmd) error {
		if len(names) == 0 {
			return nil
		}
		out, err := cmd("'" + strings.Join(names, "','") + "'").Output() // names checked: [a-z0-9_]
		if err != nil {
			return fmt.Errorf("list %ss: %v", label, err)
		}
		have := map[string]bool{}
		for _, line := range strings.Split(string(out), "\n") {
			have[strings.TrimSpace(line)] = true
		}
		for _, n := range names {
			if !have[n] {
				missing = append(missing, label+" "+n)
			}
		}
		return nil
	}
	for _, name := range myDBs {
		s, err := serverOf(name)
		if err != nil {
			return nil, err
		}
		there, err := s.hasDatabase(name)
		if err != nil {
			return nil, err
		}
		if !there {
			missing = append(missing, "database "+name)
		}
	}
	for _, user := range myUsers {
		there, err := dbUserAnywhere(user)
		if err != nil {
			return nil, err
		}
		if !there {
			missing = append(missing, "database user "+user)
		}
	}
	psql := func(q string) func(string) *exec.Cmd {
		return func(list string) *exec.Cmd {
			return exec.Command("runuser", "-u", "postgres", "--", "psql", "-tAc", fmt.Sprintf(q, list))
		}
	}
	for _, c := range []struct {
		label string
		names []string
		cmd   func(string) *exec.Cmd
	}{

		{"database", pgDBs, psql("SELECT datname FROM pg_database WHERE datname IN (%s)")},
		{"database user", pgUsers, psql("SELECT rolname FROM pg_roles WHERE rolname IN (%s)")},
	} {
		if err := check(c.label, c.names, c.cmd); err != nil {
			return nil, err
		}
	}
	return map[string]any{"missing": missing}, nil
}

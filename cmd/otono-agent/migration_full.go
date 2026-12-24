package main

// The normal restore of an archive: it is measured, unpacked as a whole into a staging folder, and the home is
// copied from there. That needs room for the home twice; migration_stream.go is the way with less room.

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// archiveSizes is what an archive holds, unpacked: all of it, and of that the home and the database dumps.
type archiveSizes struct{ total, home, databases int64 }

// measureArchive reads the archive to its end: the sizes, whether its names are safe, and whether it is whole
// (gzip checks its sum), all before anything is written.
func measureArchive(payload map[string]any, archive string) (sizes archiveSizes, err error) {
	counter := archiveCounter(payload, archive, "checking the archive", 2, 10)
	r, f, err := openArchive(archive, counter)
	if err != nil {
		return sizes, fmt.Errorf("archive is unreadable: %w", err)
	}
	defer f.Close()
	stop := counter.clock.guard(copyQuiet, nil, func() { _ = f.Close() })
	defer func() {
		if why := stop(); why != nil && err != nil {
			err = fmt.Errorf("archive: %w", why)
		}
	}()
	for tr := tar.NewReader(r); ; {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return sizes, fmt.Errorf("archive is unreadable: %w", err)
		}
		// A path part "..", not two dots inside a name (photo..jpg).
		if strings.HasPrefix(hdr.Name, "/") || slices.Contains(strings.Split(hdr.Name, "/"), "..") {
			return sizes, errors.New("unsafe archive entry")
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeGNUSparse {
			continue
		}
		if hdr.Size < 0 || hdr.Size > 1<<50 || sizes.total > 1<<50 { // a made-up size must not overflow the sum
			return sizes, errors.New("archive entry with an impossible size")
		}
		sizes.total += hdr.Size
		switch name := "/" + strings.TrimPrefix(hdr.Name, "./"); {
		case strings.Contains(name, "/homedir/"):
			sizes.home += hdr.Size
		case strings.Contains(name, "/mysql/"):
			sizes.databases += hdr.Size
		}
	}
	if _, err := io.Copy(io.Discard, r); err != nil {
		return sizes, fmt.Errorf("archive is unreadable: %w", err)
	}
	return sizes, nil
}

// maybeTight warns at once, from the size of the file alone, when a large archive may not fit as a whole: measuring
// it reads all of it, minutes for each 10 GB. A small one is measured straight away.
// shortcut: unpacked counts as 1.5 times the file; measureArchive finds the ones that grow more.
func maybeTight(archive, staging, homes string) string {
	info, err := os.Stat(archive)
	if err != nil || info.Size() < 2<<30 {
		return ""
	}
	size := info.Size() + info.Size()/2
	whole := diskFits([]diskNeed{{staging, size}, {homes, size}})
	if whole == nil {
		return ""
	}
	return fmt.Sprintf("Space may be tight, going by the size of the archive (%d MB): %v. Restore it in pieces, or check exactly: that reads the whole archive, and restores it the normal way if it fits", info.Size()>>20, whole)
}

// fit says whether the archive can be unpacked as a whole beside the account. tight is the warning when only a
// restore in pieces has the room; err when that has not either.
func (n archiveSizes) fit(staging, homes, databases string) (tight string, err error) {
	whole := diskFits([]diskNeed{{staging, n.total}, {homes, n.home}, {databases, n.databases}})
	if whole == nil {
		return "", nil
	}
	if err := diskFits([]diskNeed{{staging, n.total - n.home}, {homes, n.home}, {databases, n.databases}}); err != nil {
		return "", err
	}
	return fmt.Sprintf("Space is tight: %v. Restored in pieces, the account needs %d MB. Free some space and start the restore again, or restore it in pieces (a fetched archive is kept for 7 days)", whole, (n.total+n.databases)>>20), nil
}

// unpackArchive unpacks the whole archive into a folder below staging. The archive comes from another server and is
// untrusted: root later copies, chowns and chmods its files by path, so a link (cron/<user> -> /etc/shadow)
// would be followed. Links stay only inside homedir/, which is copied with links as links; others are dropped.
func unpackArchive(payload map[string]any, archive, staging, into string, flat bool) (dropped []string, err error) {
	counter := archiveCounter(payload, archive, "unpacking the archive", 10, 30)
	r, f, err := openArchive(archive, counter)
	if err != nil {
		return nil, fmt.Errorf("archive is unreadable: %w", err)
	}
	defer f.Close()
	cmd := exec.Command("tar", "--no-same-owner", "-xf", "-", "-C", into)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.Stdin = r
	if out, err := copyCmdOutput(counter.clock, copyQuiet, cmd); err != nil {
		return nil, fmt.Errorf("extract: %s", strings.TrimSpace(lastLines(string(out), 3)+" "+err.Error()))
	}
	// The panel's own backup holds a home and databases only: anything else in it (DNS
	// zones, mail, certificates in cPanel's layout) is not restored from it.
	if flat {
		entries, err := os.ReadDir(into)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if entry.Name() != "homedir" && entry.Name() != "mysql" {
				if err := os.RemoveAll(filepath.Join(into, entry.Name())); err != nil {
					return nil, err
				}
			}
		}
	}
	return cpmoveEntriesSafe(staging)
}

// copyUnpackedHome copies the unpacked home into the account's. Written by the account's own user, never as root:
// on a restore over a live account the user could swap a folder for a link and have root write outside the home.
func copyUnpackedHome(payload map[string]any, source, username, home string, size int64) error {
	clock := clockOf(payload)
	pack := exec.Command("tar", "-C", filepath.Join(source, "homedir"), "-cf", "-", ".")
	files, err := pack.StdoutPipe()
	if err != nil {
		return err
	}
	var packErr bytes.Buffer
	pack.Stderr = &packErr
	packed, err := startCopy(clock, copyQuiet, pack)
	if err != nil {
		return err
	}
	counter := newStepWriter(payload, clock, "copying the files", size, 30, 60)
	problems := &cappedBuffer{limit: 1 << 16}
	err = userCopy(clock, copyQuiet, username, home, io.TeeReader(files, counter), io.Discard, problems, "tar", "-xpf", "-", "--no-overwrite-dir", "-C", home)
	_, _ = io.Copy(io.Discard, files) // let tar end when the unpacking stopped early
	if werr := packed(); err == nil && werr != nil {
		return errors.New(lastLines(packErr.String()+"\n"+werr.Error(), 3))
	}
	if err != nil {
		// Also when the home holds a file the user may not replace: named here, not skipped.
		return errors.New(strings.TrimSpace(lastLines(problems.String(), 2) + " " + err.Error()))
	}
	jobStep(payload, "copying the files: done")
	return nil
}

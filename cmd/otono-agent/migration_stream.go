package main

// Restoring an archive in pieces, for a server without the room for a normal restore (migration_full.go): it is read
// twice, without an unpacked copy of the home. The first read takes the
// settings, the mailbox passwords and the database dumps into a staging folder, the second sends the home
// straight to tar, which runs as the account's user. A 31 GB archive so needs room for the account once.

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

const maxDroppedNames = 20

// stagedArchive is what the first read found out about the home, for the second.
type stagedArchive struct {
	home     string   // the name of the home's folder in the archive as it is written there, "" without one
	homeSize int64    // unpacked
	special  []string // FIFOs, sockets and devices in the home: left out
	dropped  []string // what is not imported, for the message
}

// openArchive opens a tar or tar.gz archive as the plain tar stream. seen gets the bytes of the file
// itself, so that a copy can show how far it is.
func openArchive(file string, seen io.Writer) (io.Reader, *os.File, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, nil, err
	}
	r := bufio.NewReaderSize(io.TeeReader(f, seen), 1<<20) // small reads are slow over NFS
	if magic, _ := r.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(r)
		if err != nil {
			_ = f.Close()
			return nil, nil, err
		}
		return gz, f, nil
	}
	return r, f, nil
}

// archiveCounter shows a read of the archive as a step of the job, by the bytes of the file.
func archiveCounter(payload map[string]any, archive, label string, from, to int64) *stepWriter {
	var size int64
	if info, err := os.Stat(archive); err == nil {
		size = info.Size()
	}
	return newStepWriter(payload, clockOf(payload), label, size, from, to)
}

// importReadsHome names the files of the home that the import itself reads (migration_cpanel.go).
func importReadsHome(rel []string) bool {
	return rel[0] == "etc" || rel[0] == ".autorespond" || len(rel) == 2 && rel[0] == "public_html" && rel[1] == "index.html"
}

// stageArchive does the first read. The archive is not trusted: only plain files and folders are made
// below into, whatever the archive says about links, owners and modes. flat is the panel's own backup, which
// has no account folder at its top; only its home and databases count.
func stageArchive(payload map[string]any, archive, into string, flat bool) (staged stagedArchive, err error) {
	counter := archiveCounter(payload, archive, "reading the archive", 2, 30)
	r, f, err := openArchive(archive, counter)
	if err != nil {
		return staged, fmt.Errorf("archive is unreadable: %w", err)
	}
	defer f.Close()
	stop := counter.clock.guard(copyQuiet, nil, func() { _ = f.Close() })
	defer func() {
		if why := stop(); why != nil && err != nil {
			err = fmt.Errorf("archive: %w", why)
		}
	}()
	drop := func(format string, args ...any) {
		if staged.dropped = append(staged.dropped, fmt.Sprintf(format, args...)); len(staged.dropped) > 10000 {
			staged.dropped = staged.dropped[:10000]
		}
	}
	top := 1 // where homedir/ stands in a name
	if flat {
		top = 0
	}
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return staged, fmt.Errorf("archive is unreadable: %w", err)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		// A path part "..", not two dots inside a name (photo..jpg).
		if strings.HasPrefix(hdr.Name, "/") || slices.Contains(strings.Split(hdr.Name, "/"), "..") {
			return staged, errors.New("unsafe archive entry")
		}
		if hdr.Size < 0 || hdr.Size > 1<<50 || staged.homeSize > 1<<50 { // a made-up size must not overflow the sum
			return staged, errors.New("archive entry with an impossible size")
		}
		name := path.Clean(hdr.Name)
		if name == "." {
			continue
		}
		parts := strings.Split(name, "/")
		plain := hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeGNUSparse
		inHome := len(parts) > top && parts[top] == "homedir"
		if inHome {
			if len(parts) == top+1 && hdr.Typeflag != tar.TypeDir {
				return staged, fmt.Errorf("unsafe archive entry: %s", name)
			}
			prefix := hdr.Name[:strings.Index("/"+hdr.Name+"/", "/homedir/")+len("homedir")]
			if path.Clean(prefix) != strings.Join(parts[:top+1], "/") || staged.home != "" && staged.home != prefix {
				return staged, errors.New("the archive names its home folder in two ways")
			}
			staged.home = prefix
			rel := parts[top+1:]
			switch {
			case plain:
				staged.homeSize += hdr.Size
			case hdr.Typeflag == tar.TypeFifo || hdr.Typeflag == tar.TypeChar || hdr.Typeflag == tar.TypeBlock:
				drop("%q is not a file: not imported", "homedir/"+strings.Join(rel, "/"))
				if staged.special = append(staged.special, hdr.Name); len(staged.special) > 500 {
					return staged, errors.New("the home in the archive holds more than 500 devices or pipes")
				}
			}
			if len(rel) > 0 && !(len(rel) == 1 && rel[0] == "public_html" && hdr.Typeflag == tar.TypeDir) && !importReadsHome(rel) {
				continue
			}
			if !plain && hdr.Typeflag != tar.TypeDir {
				continue // a link: the user's own tar makes it, and the import does not follow it
			}
		} else if flat && parts[0] != "mysql" {
			continue
		}
		target := filepath.Join(into, filepath.FromSlash(name))
		switch {
		case hdr.Typeflag == tar.TypeDir:
			if err := os.MkdirAll(target, 0700); err != nil {
				return staged, err
			}
		case plain:
			if err := diskFits([]diskNeed{{into, hdr.Size}}); err != nil {
				return staged, err
			}
			if err := stageFile(target, tr); err != nil {
				return staged, fmt.Errorf("unpack %s: %w", name, err)
			}
		case hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink:
			drop("%q is a link outside the home folder: not imported", strings.Join(parts[top:], "/"))
		default:
			return staged, fmt.Errorf("unsafe archive entry: %s", name)
		}
	}
	// The rest of the file: gzip checks its sum at the end.
	if _, err := io.Copy(io.Discard, r); err != nil {
		return staged, fmt.Errorf("archive is unreadable: %w", err)
	}
	if more := len(staged.dropped) - maxDroppedNames; more > 0 {
		staged.dropped = append(staged.dropped[:maxDroppedNames], fmt.Sprintf("%d more links or special files: not imported", more))
	}
	return staged, nil
}

func stageFile(target string, r io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// copyHome does the second read. Written by the account's own user, never as root: on a restore over a
// live account the user could swap a folder for a link and have root write outside the home.
func (staged stagedArchive) copyHome(payload map[string]any, archive, username, home string) error {
	counter := archiveCounter(payload, archive, "copying the files", 30, 60)
	r, f, err := openArchive(archive, counter)
	if err != nil {
		return err
	}
	defer f.Close()
	args := []string{"tar", "-xpf", "-", "--no-overwrite-dir", "--no-wildcards", "--anchored", fmt.Sprintf("--strip-components=%d", strings.Count(staged.home, "/")+1), "-C", home}
	for _, name := range staged.special {
		args = append(args, "--exclude="+name)
	}
	problems := &cappedBuffer{limit: 1 << 16}
	if err := userCopy(counter.clock, copyQuiet, username, home, r, io.Discard, problems, append(args, "--", staged.home)...); err != nil {
		// Also when the home holds a file the user may not replace: named here, not skipped.
		return errors.New(strings.TrimSpace(lastLines(problems.String(), 2) + " " + err.Error()))
	}
	jobStep(payload, "copying the files: done")
	return nil
}

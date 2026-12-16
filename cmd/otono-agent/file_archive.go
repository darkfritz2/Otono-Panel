package main

// Archives for the File Manager (file.archive, file.extract). The packing and unpacking
// run in this binary as the account user ("otono-agent fm-archive ..." through userRun),
// never as root, and in Go rather than zip/unzip/bzip2: those are not installed on every
// server, and the Go readers let us check every entry before anything is written.
//
// Extraction refuses the whole archive when one entry is unsafe: a name that is absolute
// or climbs out with "..", or an entry that is not a plain file or folder (symlinks, hard
// links, devices, FIFOs). Files are written through an os.Root on the target folder, so
// even a symlink the user already has inside it cannot lead a write outside.

import (
	"archive/tar"
	"archive/zip"
	"compress/bzip2"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const fmAgentBinary = "/usr/local/bin/otono-agent"

// The helper is dispatched here rather than in main(): it must run before main sets up
// the node layout, which needs root, and it keeps the shared main.go untouched.
func init() {
	if len(os.Args) < 2 || os.Args[1] != "fm-archive" {
		return
	}
	if err := fmArchiveMain(os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

// fmArchiveMain is the helper's command line:
//
//	fm-archive extract <archive> <folder>
//	fm-archive create <zip|tar.gz> <target> <base folder> <name>...
func fmArchiveMain(args []string) error {
	if os.Geteuid() == 0 {
		return errors.New("fm-archive must run as the account user")
	}
	switch {
	case len(args) == 3 && args[0] == "extract":
		return fmExtract(args[1], args[2])
	case len(args) >= 5 && args[0] == "create":
		return fmCreate(args[1], args[2], args[3], args[4:])
	}
	return errors.New("usage: fm-archive extract <archive> <folder> | create <format> <target> <base> <name>...")
}

// fmArchiveKind names the format by the file name, or "" when it is not one we unpack.
func fmArchiveKind(name string) string {
	lower := strings.ToLower(name)
	for _, k := range []struct{ suffix, kind string }{
		{".tar.gz", "tar.gz"}, {".tgz", "tar.gz"},
		{".tar.bz2", "tar.bz2"}, {".tbz2", "tar.bz2"}, {".tbz", "tar.bz2"},
		{".tar", "tar"}, {".zip", "zip"}, {".gz", "gz"}, {".bz2", "bz2"},
	} {
		if strings.HasSuffix(lower, k.suffix) && len(lower) > len(k.suffix) {
			return k.kind
		}
	}
	return ""
}

// fmEntryName cleans one entry name, or refuses it when it could leave the target.
// Backslashes count as separators: unzip treats them so for archives made on Windows.
// It returns "" for the archive's root folder itself.
func fmEntryName(name string) (string, error) {
	clean := strings.TrimSuffix(strings.ReplaceAll(name, "\\", "/"), "/")
	if clean == "" || path.Clean(clean) == "." {
		return "", nil
	}
	if strings.ContainsRune(clean, 0) || !filepath.IsLocal(clean) {
		return "", fmt.Errorf("unsafe archive entry: %q", name)
	}
	return path.Clean(clean), nil
}

// fmItem is one entry, read from any of the formats.
type fmItem struct {
	name  string // cleaned, never ""
	dir   bool
	mode  fs.FileMode
	mtime time.Time
	open  func() (io.Reader, error)
}

// fmWalk calls fn for every entry of the archive in file (already open), in order. It
// refuses unsafe names and any entry that is not a regular file or a folder.
func fmWalk(file *os.File, kind, singleName string, fn func(fmItem) error) error {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	switch kind {
	case "zip":
		info, err := file.Stat()
		if err != nil {
			return err
		}
		zr, err := zip.NewReader(file, info.Size())
		if err != nil {
			return errors.New("not a valid zip archive")
		}
		for _, f := range zr.File {
			name, err := fmEntryName(f.Name)
			if err != nil {
				return err
			}
			mode := f.Mode()
			dir := mode.IsDir() || strings.HasSuffix(strings.ReplaceAll(f.Name, "\\", "/"), "/")
			if !dir && !mode.IsRegular() {
				return fmt.Errorf("archive entry is not a plain file or folder: %q", f.Name)
			}
			if name == "" {
				continue
			}
			if err := fn(fmItem{name: name, dir: dir, mode: mode.Perm(), mtime: f.Modified, open: func() (io.Reader, error) { return f.Open() }}); err != nil {
				return err
			}
		}
		return nil
	case "gz", "bz2":
		// One compressed file: the entry is the archive's name without the suffix.
		r, closeFn, err := fmDecompress(file, kind)
		if err != nil {
			return err
		}
		defer closeFn()
		return fn(fmItem{name: singleName, mode: 0644, open: func() (io.Reader, error) { return r, nil }})
	}
	var r io.Reader = file
	if kind != "tar" {
		dr, closeFn, err := fmDecompress(file, strings.TrimPrefix(kind, "tar."))
		if err != nil {
			return err
		}
		defer closeFn()
		r = dr
	}
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errors.New("not a valid tar archive")
		}
		dir := false
		switch h.Typeflag {
		case tar.TypeDir:
			dir = true
		case tar.TypeReg: // the reader turns the old TypeRegA into TypeReg or TypeDir
		case tar.TypeXGlobalHeader:
			continue
		default:
			return fmt.Errorf("archive entry is not a plain file or folder: %q", h.Name)
		}
		name, err := fmEntryName(h.Name)
		if err != nil {
			return err
		}
		if name == "" {
			continue
		}
		if err := fn(fmItem{name: name, dir: dir, mode: fs.FileMode(h.Mode).Perm(), mtime: h.ModTime, open: func() (io.Reader, error) { return tr, nil }}); err != nil {
			return err
		}
	}
}

// fmDecompress wraps file in a gzip ("gz") or bzip2 ("bz2") reader.
func fmDecompress(file io.Reader, kind string) (io.Reader, func(), error) {
	if kind == "bz2" {
		return bzip2.NewReader(file), func() {}, nil
	}
	gr, err := gzip.NewReader(file)
	if err != nil {
		return nil, nil, errors.New("not a valid gzip file")
	}
	return gr, func() { gr.Close() }, nil
}

// fmExtract checks every entry of archivePath, then unpacks it into folder. Both passes
// read the same open file, so a swap of the archive in between changes nothing. Files of
// the same name are replaced. It prints the number of entries written.
func fmExtract(archivePath, folder string) error {
	base := filepath.Base(archivePath)
	kind := fmArchiveKind(base)
	if kind == "" {
		return errors.New("unsupported archive type: use .zip, .tar, .tar.gz, .tgz, .tar.bz2, .gz or .bz2")
	}
	file, err := os.OpenFile(archivePath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		return errors.New("archive is not a regular file")
	}
	single, err := fmEntryName(strings.TrimSuffix(base, filepath.Ext(base)))
	if err != nil || single == "" {
		return errors.New("cannot name the unpacked file")
	}
	// First pass: the whole archive is checked before anything is written.
	if err := fmWalk(file, kind, single, func(fmItem) error { return nil }); err != nil {
		return err
	}
	root, err := os.OpenRoot(folder)
	if err != nil {
		return err
	}
	defer root.Close()
	count := 0
	err = fmWalk(file, kind, single, func(it fmItem) error {
		count++
		if it.dir {
			return root.MkdirAll(it.name, 0755)
		}
		if dir := path.Dir(it.name); dir != "." {
			if err := root.MkdirAll(dir, 0755); err != nil {
				return err
			}
		}
		// Files keep their read and execute bits; the owner can always read and write.
		mode := it.mode&0755 | 0600
		out, err := root.OpenFile(it.name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, mode)
		if err != nil {
			return err
		}
		r, err := it.open()
		if err == nil {
			_, err = io.Copy(out, r)
		}
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return fmt.Errorf("%s: %v", it.name, err)
		}
		_ = root.Chmod(it.name, mode) // a replaced file would keep its old mode otherwise
		if !it.mtime.IsZero() {
			_ = root.Chtimes(it.name, it.mtime, it.mtime)
		}
		return nil
	})
	if err != nil {
		return err
	}
	fmt.Println(count)
	return nil
}

// fmCreate packs names (entries of the folder base) into a new zip or tar.gz at target.
// Symlinks and other special files are left out: following a link could pack what it
// points at, and extract refuses archives with links anyway. It prints how many it left out.
func fmCreate(format, target, base string, names []string) error {
	if format != "zip" && format != "tar.gz" {
		return errors.New("format must be zip or tar.gz")
	}
	for _, name := range names {
		if !filepath.IsLocal(name) || strings.Contains(name, "/") {
			return fmt.Errorf("invalid name: %q", name)
		}
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return err
	}
	defer root.Close()
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0644)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return errors.New("a file of that name already exists")
		}
		return err
	}
	ok := false
	defer func() {
		out.Close()
		if !ok {
			os.Remove(target)
		}
	}()
	var zw *zip.Writer
	var gw *gzip.Writer
	var tw *tar.Writer
	skipped := 0
	if format == "zip" {
		zw = zip.NewWriter(out)
	} else {
		gw = gzip.NewWriter(out)
		tw = tar.NewWriter(gw)
	}
	for _, name := range names {
		// fs.WalkDir stats its starting point, which follows a link: skip a chosen link
		// here. Below it, WalkDir does not follow links and d.Info is an lstat.
		if info, err := root.Lstat(name); err != nil {
			return err
		} else if !info.IsDir() && !info.Mode().IsRegular() {
			skipped++
			continue
		}
		err := fs.WalkDir(root.FS(), name, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			if filepath.Join(base, p) == target {
				return nil
			}
			if !info.IsDir() && !info.Mode().IsRegular() {
				skipped++
				return nil
			}
			if zw != nil {
				h, err := zip.FileInfoHeader(info)
				if err != nil {
					return err
				}
				h.Name = p
				if info.IsDir() {
					h.Name += "/"
				} else {
					h.Method = zip.Deflate
				}
				w, err := zw.CreateHeader(h)
				if err != nil || info.IsDir() {
					return err
				}
				return fmCopyFrom(root, p, w)
			}
			h, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			h.Name = p
			h.Uname, h.Gname = "", ""
			if err := tw.WriteHeader(h); err != nil || info.IsDir() {
				return err
			}
			return fmCopyFrom(root, p, tw)
		})
		if err != nil {
			return err
		}
	}
	if zw != nil {
		err = zw.Close()
	} else if err = tw.Close(); err == nil {
		err = gw.Close()
	}
	if err != nil {
		return err
	}
	ok = true
	fmt.Println(skipped)
	return nil
}

// fmCopyFrom copies one file of root into w, never through a final symlink.
func fmCopyFrom(root *os.Root, name string, w io.Writer) error {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err
}

// fmDownloadSweep removes the temporary archives of "download as zip" (~/.otono-download-*)
// that are older than an hour: the API deletes each one after streaming it, but not when
// the agent or the API stopped in between. It runs as each home's owner, like trashPurge.
func fmDownloadSweep() {
	matches, _ := filepath.Glob("/home/*/.otono-download-*")
	more, _ := filepath.Glob("/home2/*/.otono-download-*")
	cutoff := time.Now().Add(-time.Hour)
	for _, file := range append(matches, more...) {
		info, err := os.Lstat(file)
		if err != nil || !info.Mode().IsRegular() || info.ModTime().After(cutoff) {
			continue
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid < 1000 {
			continue
		}
		home := filepath.Dir(file)
		owner, err := user.LookupId(strconv.Itoa(int(st.Uid)))
		if err != nil || !usernameRE.MatchString(owner.Username) || filepath.Clean(owner.HomeDir) != home {
			continue
		}
		if out, err := userRun(owner.Username, home, time.Minute, "", nil, "/usr/bin/rm", "-f", "--", file); err != nil {
			log.Printf("download sweep %s: %s", file, lastLines(out, 1))
		}
	}
}

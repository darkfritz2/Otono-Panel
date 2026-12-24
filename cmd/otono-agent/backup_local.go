package main

// Local and NFS backup destinations. "local" copies snapshots into a folder on this server,
// meant for a second disk or a mount the administrator manages (/mnt/backup, /backup).
// "nfs" mounts server:/export for the length of one call at a fixed point per export
// (/run/otono-nfs/<hash>), so stored remote paths stay valid for a later delete. Both use
// rclone's local backend, so test, upload and delete work as for the other types.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// System folders a local destination may not be in: root would write snapshots there.
var localDestDenied = []string{"/etc", "/root", "/home", "/home2", "/srv/home", "/proc", "/sys", "/dev", "/usr", "/boot",
	"/bin", "/sbin", "/lib", "/lib64", "/run", "/tmp", "/var/tmp", "/var/lib", "/var/log", "/var/spool", "/var/named",
	"/var/backups/otono", "/opt/otono-v3", "/var/www"}

var (
	nfsHostRE    = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]{1,253}$`)
	nfsExportRE  = regexp.MustCompile(`^/[A-Za-z0-9._/-]{0,250}$`)
	nfsOptionsRE = regexp.MustCompile(`^[a-z0-9=,._-]{0,200}$`)
)

// localDestPath checks a local destination folder: absolute, existing, and (after links
// are resolved) outside the system folders.
func localDestPath(path string) (string, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return "", errors.New("give an absolute folder, for example /mnt/backup")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", errors.New("the folder does not exist; create or mount it first")
	}
	if info, err := os.Stat(resolved); err != nil || !info.IsDir() {
		return "", errors.New("not a folder")
	}
	if err := notSystemFolder(resolved); err != nil {
		return "", err
	}
	return resolved, nil
}

// notSystemFolder refuses a resolved folder inside one of localDestDenied, or the root.
func notSystemFolder(resolved string) error {
	if resolved == "/" {
		return errors.New("not the root folder")
	}
	for _, denied := range localDestDenied {
		if resolved == denied || strings.HasPrefix(resolved, denied+"/") {
			return fmt.Errorf("%s is a system folder; use a separate disk or mount such as /mnt/backup", resolved)
		}
	}
	return nil
}

// insideFolder creates dir (create: not when the destination is only read, where a mistyped
// folder must not look like an empty one) and checks that, with links resolved, it is still inside base
// (a link in the sub-folder, or one on an NFS share, could point anywhere on this server)
// and not a system folder.
func insideFolder(base, dir string, create bool) (string, error) {
	if create {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return "", err
		}
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if os.IsNotExist(err) {
		return "", errors.New("the sub-folder does not exist at the destination")
	}
	if err != nil {
		return "", err
	}
	if resolved != base && !strings.HasPrefix(resolved, base+"/") {
		return "", errors.New("the sub-folder leads outside the destination folder")
	}
	// The agent's own NFS mount is below /run, itself a system folder.
	if !strings.HasPrefix(resolved, nfsRoot+"/") {
		if err := notSystemFolder(resolved); err != nil {
			return "", err
		}
	}
	return resolved, nil
}

// nfsRoot holds the mount points of NFS destinations; a variable for the test.
var nfsRoot = "/run/otono-nfs"

// nfsMount mounts the destination's export and returns the folder to use and a function
// that unmounts it.
func nfsMount(config map[string]any) (string, func(), error) {
	host := fmt.Sprint(config["host"])
	export := fmt.Sprint(config["export"])
	options := fmt.Sprint(config["options"])
	if config["options"] == nil {
		options = ""
	}
	if !nfsHostRE.MatchString(host) || !nfsExportRE.MatchString(export) || strings.Contains(export, "..") || !nfsOptionsRE.MatchString(options) {
		return "", nil, errors.New("NFS server, export or options are not valid")
	}
	if _, err := exec.LookPath("mount.nfs"); err != nil {
		if out, err := dnfChange(10*time.Minute, "-y", "install", "nfs-utils"); err != nil {
			return "", nil, fmt.Errorf("installing nfs-utils: %s", lastLines(out, 2))
		}
	}
	sum := sha256.Sum256([]byte(host + ":" + export))
	point := filepath.Join(nfsRoot, hex.EncodeToString(sum[:6]))
	if err := os.MkdirAll(point, 0700); err != nil {
		return "", nil, err
	}
	// nosuid,nodev,noexec: the share's content is not trusted; the agent only writes there.
	// Last, so the administrator's options cannot turn them off (mount takes the last one).
	opts := "nosuid,nodev,noexec"
	if options != "" {
		opts = options + "," + opts
	}
	if exec.Command("mountpoint", "-q", point).Run() != nil {
		if out, err := runFor(2*time.Minute, "mount", "-t", "nfs", "-o", opts, host+":"+export, point); err != nil {
			return "", nil, fmt.Errorf("mount %s:%s: %s", host, export, lastLines(out, 2))
		}
	}
	unmount := func() { _, _ = runFor(2*time.Minute, "umount", point) }
	return point, unmount, nil
}

// localDestination resolves the folder of a local or NFS destination (mounting NFS) and
// returns it with a cleanup function.
func localDestination(typ string, config map[string]any, create bool) (string, func(), error) {
	sub := strings.Trim(fmt.Sprint(config["path"]), "/")
	if config["path"] == nil {
		sub = ""
	}
	if strings.Contains(sub, "..") {
		return "", nil, errors.New("path may not contain ..")
	}
	if typ == "local" {
		base, err := localDestPath(fmt.Sprint(config["folder"]))
		if err != nil {
			return "", nil, err
		}
		dir, err := insideFolder(base, filepath.Join(base, sub), create)
		if err != nil {
			return "", nil, err
		}
		return dir, func() {}, nil
	}
	// One NFS call at a time: a second call could unmount the share under the first, which
	// would then write into the empty mount point (tmpfs) and report success.
	nfsMu.Lock()
	point, unmount, err := nfsMount(config)
	if err != nil {
		nfsMu.Unlock()
		return "", nil, err
	}
	release := func() { unmount(); nfsMu.Unlock() }
	if exec.Command("mountpoint", "-q", point).Run() != nil {
		release()
		return "", nil, errors.New("the NFS export is not mounted")
	}
	dir, err := insideFolder(point, filepath.Join(point, sub), create)
	if err != nil {
		release()
		return "", nil, err
	}
	return dir, release, nil
}

var nfsMu sync.Mutex

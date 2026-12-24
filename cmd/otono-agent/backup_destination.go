package main

// Backup destinations (backup.destination): upload, test and delete on S3, FTP, WebDAV,
// Google Drive, a local folder or an NFS export through rclone (backup_local.go), or on an
// SSH host through rsync. Credentials
// live in a temporary folder for the length of one call.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// destinationConfig reads the destination type, config and secret from the payload.
func destinationConfig(payload map[string]any) (string, map[string]any, map[string]any, error) {
	typ := strings.ToLower(str(payload, "type"))
	config, _ := payload["config"].(map[string]any)
	secret, _ := payload["secret"].(map[string]any)
	if config == nil {
		config = map[string]any{}
	}
	if secret == nil {
		secret = map[string]any{}
	}
	if typ != "s3" && typ != "ftp" && typ != "google-drive" && typ != "rsync" && typ != "webdav" && typ != "local" && typ != "nfs" {
		return "", nil, nil, errors.New("unsupported backup destination")
	}
	// Values go into an rclone config file or a command line: a newline would add settings.
	for _, values := range []map[string]any{config, secret} {
		for key, value := range values {
			switch value.(type) {
			case nil, string, bool, float64:
			default: // a list or object would carry its line breaks past the check below
				return "", nil, nil, fmt.Errorf("%s must be text or a number", key)
			}
			if text, ok := value.(string); ok && strings.ContainsAny(text, "\r\n\x00") && key != "serviceAccount" && key != "privateKey" {
				return "", nil, nil, fmt.Errorf("%s may not contain a line break", key)
			}
		}
	}
	return typ, config, secret, nil
}

// destText is a config value as text; a key that is missing is empty, not "<nil>".
func destText(value any) string {
	if value == nil {
		return ""
	}
	return fmt.Sprint(value)
}

// rcloneConfig writes a one-remote rclone config ([dest]) into tempDir and returns its
// path and the remote path to use.
func rcloneConfig(typ string, config, secret map[string]any, tempDir string) (string, string, error) {
	var builder strings.Builder
	builder.WriteString("[dest]\n")
	switch typ {
	case "s3":
		builder.WriteString("type = s3\nprovider = Other\n")
		for k, v := range map[string]string{
			"access_key_id": destText(secret["accessKey"]), "secret_access_key": destText(secret["secretKey"]),
			"endpoint": destText(config["endpoint"]), "region": destText(config["region"]),
		} {
			if v != "" {
				builder.WriteString(k + " = " + v + "\n")
			}
		}
	case "ftp":
		builder.WriteString("type = ftp\n")
		builder.WriteString("host = " + destText(config["host"]) + "\n")
		builder.WriteString("user = " + destText(config["username"]) + "\n")
		builder.WriteString("pass = " + obscurePassword(destText(secret["password"])) + "\n")
		if port := destText(config["port"]); port != "" {
			builder.WriteString("port = " + port + "\n")
		}
		if tls, _ := config["tls"].(bool); tls {
			builder.WriteString("tls = true\n")
		}
	case "webdav":
		builder.WriteString("type = webdav\nvendor = other\n")
		builder.WriteString("url = " + destText(config["url"]) + "\n")
		builder.WriteString("user = " + destText(config["username"]) + "\n")
		builder.WriteString("pass = " + obscurePassword(destText(secret["password"])) + "\n")
	case "local", "nfs":
		builder.WriteString("type = local\n")
	case "google-drive":
		account := destText(secret["serviceAccount"])
		if account == "" {
			return "", "", errors.New("Google Drive service account JSON is required")
		}
		accountPath := filepath.Join(tempDir, "service-account.json")
		if err := os.WriteFile(accountPath, []byte(account), 0600); err != nil {
			return "", "", err
		}
		builder.WriteString("type = drive\nscope = drive\nservice_account_file = " + accountPath + "\n")
	}
	path := filepath.Join(tempDir, "rclone.conf")
	if err := os.WriteFile(path, []byte(builder.String()), 0600); err != nil {
		return "", "", err
	}
	remotePath := strings.TrimPrefix(destText(config["path"]), "/")
	if typ == "s3" {
		bucket := strings.Trim(destText(config["bucket"]), "/")
		if bucket != "" {
			remotePath = strings.Trim(bucket+"/"+remotePath, "/")
		}
	}
	return path, "dest:" + remotePath, nil
}

// obscurePassword encodes a password the way rclone config files expect.
func obscurePassword(value string) string {
	if value == "" {
		return ""
	}
	// On stdin: an argument is readable by every local user in the process list, and a
	// password that starts with "-" would be read as an option.
	cmd := exec.Command("rclone", "obscure", "-")
	cmd.Stdin = strings.NewReader(value)
	out, err := cmd.Output()
	if err != nil {
		return "" // never the plain password in the config: rclone could not read it anyway
	}
	return strings.TrimSpace(string(out))
}

// The host and user name are one ssh argument: a leading "-" would make it an option
// (-oProxyCommand=... runs a command as root).
var (
	sshHostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$`)
	sshUserRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)
)

// sshDestValid checks the parts of an rsync destination that reach ssh's command line.
func sshDestValid(host, user, port string) error {
	if !sshHostRE.MatchString(host) {
		return errors.New("the rsync host must be a host name or an IPv4 address")
	}
	if user != "" && !sshUserRE.MatchString(user) {
		return errors.New("the rsync user name is not valid")
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return errors.New("the rsync port must be 1 to 65535")
	}
	return nil
}

// insideRemote reports whether a stored rclone path names something inside the destination's
// folder: never the folder itself, which a purge would empty.
func insideRemote(stored, remote string) bool {
	prefix := strings.TrimSuffix(remote, "/") + "/"
	return strings.HasPrefix(stored, prefix) && strings.Trim(strings.TrimPrefix(stored, prefix), "/") != "" && !strings.Contains(stored, "..")
}

// backupStoragePath reports whether path is a clean path inside backup storage.
func backupStoragePath(path string) bool {
	return strings.HasPrefix(path, "/var/backups/otono/") && filepath.Clean(path) == path
}

var rsyncSafePathRE = regexp.MustCompile(`^[A-Za-z0-9/._-]+$`)

// rsyncDeletePath turns a stored upload target, [user@]host:<path>/<name>, into the path
// rm gets on the remote host. ssh hands rm's arguments to the remote shell as one line, so
// only plain path characters pass, and only inside the destination's folder, which must not
// be the remote root or home.
func rsyncDeletePath(stored, folder string) (string, error) {
	remote := stored
	if i := strings.Index(remote, ":"); i >= 0 {
		remote = remote[i+1:]
	}
	folder = strings.TrimSuffix(folder, "/")
	if !rsyncSafePathRE.MatchString(remote) || strings.Contains(remote, "..") || folder == "" || folder == "." ||
		!strings.HasPrefix(remote, folder+"/") || len(remote) <= len(folder)+1 {
		return "", errors.New("remotePath is outside the destination folder")
	}
	return remote, nil
}

// backupDestination runs one action against a destination: test, delete, list or fetch
// (backup_remote.go), or upload (the default). drop removes a fetched archive from this server.
func backupDestination(payload map[string]any) (map[string]any, error) {
	if str(payload, "action") == "drop" {
		return remoteDrop(payload)
	}
	if str(payload, "action") == "key" {
		return ownBackupKey()
	}
	typ, config, secret, err := destinationConfig(payload)
	if err != nil {
		return nil, err
	}
	action := str(payload, "action")
	// A restic-engine snapshot folder without its archive has no home in it: uploading it
	// would report success for a copy that cannot restore the site.
	if action == "upload" && fileExists(filepath.Join(str(payload, "path"), resticMarker)) {
		return nil, errors.New("this backup has no archive to upload: with the restic engine an archive is made only when a destination is enabled at backup time")
	}
	if typ == "rsync" {
		host := destText(config["host"])
		user := destText(config["username"])
		remotePath := destText(config["path"])
		key := destText(secret["privateKey"])
		if host == "" || remotePath == "" {
			return nil, errors.New("rsync host and path are required")
		}
		port := destText(config["port"])
		if port == "" {
			port = "22"
		}
		if err := sshDestValid(host, user, port); err != nil {
			return nil, err
		}
		dir, err := os.MkdirTemp("/var/lib/otono-agent", "rsync-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)
		// The same options for the copy, the test and the delete: all three must reach one port.
		sshOpts := []string{"-p", port, "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new"}
		if key != "" {
			keyPath := filepath.Join(dir, "id_key")
			if err := os.WriteFile(keyPath, []byte(key), 0600); err != nil {
				return nil, err
			}
			sshOpts = append(sshOpts, "-i", keyPath)
		}
		args := []string{"-az", "--delete", "-e", "ssh " + strings.Join(sshOpts, " ")}
		target := host + ":" + remotePath
		if user != "" {
			target = user + "@" + target
		}
		if action == "delete" {
			remote, err := rsyncDeletePath(str(payload, "remotePath"), remotePath)
			if err != nil {
				return nil, err
			}
			sshArgs := append(sshOpts, target[:strings.Index(target, ":")], "rm", "-rf", "--", remote, backupMACPath(remote))
			if out, err := exec.Command("ssh", sshArgs...).CombinedOutput(); err != nil {
				return nil, fmt.Errorf("rsync remote delete: %s", strings.TrimSpace(string(out)))
			}
			return map[string]any{"deleted": true, "remotePath": remote}, nil
		}
		if action == "test" {
			sshArgs := append(sshOpts, target[:strings.Index(target, ":")], "true")
			if out, err := exec.Command("ssh", sshArgs...).CombinedOutput(); err != nil {
				return nil, fmt.Errorf("rsync ssh test: %s", strings.TrimSpace(string(out)))
			}
			return map[string]any{"ok": true}, nil
		}
		if action == "list" || action == "fetch" {
			return remoteAction(action, rsyncRemote(target, sshOpts), payload)
		}
		local := str(payload, "path")
		if !backupStoragePath(local) {
			return nil, errors.New("local path is outside backup storage")
		}
		source := local + "/"
		if info, err := os.Stat(local); err == nil && !info.IsDir() {
			source = local
		}
		sources := []string{source}
		if fileExists(backupMACPath(local)) {
			sources = append(sources, backupMACPath(local))
		}
		for i, source := range sources {
			to := target + "/" + filepath.Base(local)
			if i > 0 {
				to = backupMACPath(to)
			}
			err := uploadVerified(func(again ...string) error {
				if out, err := copyOutput(clockOf(payload), workQuiet, "rsync", append(append(slices.Clone(args), again...), source, to)...); err != nil {
					return fmt.Errorf("rsync upload: %s", strings.TrimSpace(string(out)))
				}
				return nil
			}, func() error { return verifyRsyncUpload(clockOf(payload), source, to, sshOpts) })
			if err != nil {
				return nil, err
			}
		}
		return map[string]any{"remotePath": target + "/" + filepath.Base(local), "verified": "checksum"}, nil
	}
	dir, err := os.MkdirTemp("/var/lib/otono-agent", "dest-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	configPath, remote, err := rcloneConfig(typ, config, secret, dir)
	if err != nil {
		return nil, err
	}
	if typ == "local" || typ == "nfs" {
		folder, cleanup, err := localDestination(typ, config, action != "list" && action != "fetch")
		if err != nil {
			return nil, err
		}
		defer cleanup()
		remote = "dest:" + folder
	}
	if action == "delete" {
		remotePath := str(payload, "remotePath")
		if remotePath == "" {
			return nil, errors.New("remotePath is required")
		}
		if !insideRemote(remotePath, remote) {
			return nil, errors.New("remotePath is outside the destination folder")
		}
		if strings.HasSuffix(remotePath, ".enc") || remotePanelRE.MatchString(filepath.Base(remotePath)) { // older copies have no MAC or signature beside them
			_ = exec.Command("rclone", "--config", configPath, "deletefile", backupMACPath(remotePath)).Run()
		}
		if out, err := exec.Command("rclone", "--config", configPath, "deletefile", remotePath).CombinedOutput(); err != nil {
			if out2, err2 := exec.Command("rclone", "--config", configPath, "purge", remotePath).CombinedOutput(); err2 != nil {
				// Already gone (removed by hand): the copy is deleted, so its record may go.
				if strings.Contains(string(out)+string(out2), "not found") {
					return map[string]any{"deleted": true, "remotePath": remotePath}, nil
				}
				return nil, fmt.Errorf("remote delete: %s / %s", strings.TrimSpace(string(out)), strings.TrimSpace(string(out2)))
			}
		}
		return map[string]any{"deleted": true, "remotePath": remotePath}, nil
	}
	if action == "test" {
		if out, err := exec.Command("rclone", "--config", configPath, "lsd", remote).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("destination test: %s", strings.TrimSpace(string(out)))
		}
		return map[string]any{"ok": true}, nil
	}
	if action == "list" || action == "fetch" {
		return remoteAction(action, rcloneRemote(configPath, remote), payload)
	}
	local := str(payload, "path")
	if !backupStoragePath(local) {
		return nil, errors.New("local path is outside backup storage")
	}
	// copyto names the target file itself; copy takes a target folder.
	folder := strings.TrimSuffix(remote, "/")
	remote = folder + "/" + filepath.Base(local)
	command, checkIn := "copy", remote
	if info, err := os.Stat(local); err == nil && !info.IsDir() {
		command, checkIn = "copyto", folder
	}
	verified := ""
	err = uploadVerified(func(again ...string) error {
		args := append([]string{"--config", configPath, command, local, remote}, again...)
		if out, err := copyOutput(clockOf(payload), copyQuiet, "rclone", args...); err != nil {
			return fmt.Errorf("rclone upload: %s", strings.TrimSpace(string(out)))
		}
		return nil
	}, func() (err error) {
		verified, err = verifyRcloneUpload(clockOf(payload), configPath, local, checkIn)
		return err
	})
	if err != nil {
		return nil, err
	}
	if command == "copy" {
		verified += "; files only, as rclone leaves out links and empty folders"
	}
	if mac := backupMACPath(local); fileExists(mac) {
		// Checked like the backup: without its MAC file an encrypted copy cannot be opened again.
		err := uploadVerified(func(again ...string) error {
			args := append([]string{"--config", configPath, "copyto", mac, backupMACPath(remote)}, again...)
			if out, err := exec.Command("rclone", args...).CombinedOutput(); err != nil {
				return fmt.Errorf("rclone upload: %s", strings.TrimSpace(string(out)))
			}
			return nil
		}, func() error {
			_, err := verifyRcloneUpload(clockOf(payload), configPath, mac, folder)
			return err
		})
		if err != nil {
			return nil, err
		}
	}
	return map[string]any{"remotePath": remote, "verified": verified}, nil
}

// uploadVerified sends a copy and checks it. One that differs is sent once more in full: rsync and
// rclone skip a file whose size and time match, so a damaged copy would fail every later try too.
func uploadVerified(send func(again ...string) error, verify func() error) error {
	if err := send(); err != nil {
		return err
	}
	if verify() == nil {
		return nil
	}
	if err := send("--ignore-times"); err != nil {
		return err
	}
	return verify()
}

// verifyRsyncUpload reads the copy at the destination again and compares every checksum: the upload's
// own check ends before the other side has written the file to its disk.
func verifyRsyncUpload(clock *copyClock, source, to string, sshOpts []string) error {
	cmd := exec.Command("rsync", "-rlcn", "--out-format=%n", "-e", "ssh "+strings.Join(sshOpts, " "), source, to)
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := runCopy(clock, workQuiet, cmd); err != nil {
		return fmt.Errorf("the copy at the destination could not be checked: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if line != "" && !strings.HasPrefix(line, "skipping non-regular file") {
			return errors.New("the copy at the destination differs from the backup: " + line)
		}
	}
	return nil
}

// verifyRcloneUpload compares the copy in folder with local and says how: by checksum, or by size where
// the destination has no checksums (FTP, most WebDAV servers).
func verifyRcloneUpload(clock *copyClock, configPath, local, folder string) (string, error) {
	out, err := copyOutput(clock, workQuiet, "rclone", "--config", configPath, "check", local, folder, "--one-way")
	if err != nil {
		return "", fmt.Errorf("the copy at the destination differs from the backup: %s", lastLines(strings.TrimSpace(string(out)), 3))
	}
	if strings.Contains(string(out), "hashes could not be checked") {
		return "size", nil
	}
	return "checksum", nil
}

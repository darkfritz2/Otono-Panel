package main

// Backup destinations (backup.destination): upload, test and delete on S3, FTP, WebDAV,
// Google Drive, a local folder or an NFS export through rclone (backup_local.go), or on an
// SSH host through rsync. Credentials
// live in a temporary folder for the length of one call.

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
			if text, ok := value.(string); ok && strings.ContainsAny(text, "\r\n\x00") && key != "serviceAccount" && key != "privateKey" {
				return "", nil, nil, fmt.Errorf("%s may not contain a line break", key)
			}
		}
	}
	return typ, config, secret, nil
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
			"access_key_id": fmt.Sprint(secret["accessKey"]), "secret_access_key": fmt.Sprint(secret["secretKey"]),
			"endpoint": fmt.Sprint(config["endpoint"]), "region": fmt.Sprint(config["region"]),
		} {
			if v != "" {
				builder.WriteString(k + " = " + v + "\n")
			}
		}
	case "ftp":
		builder.WriteString("type = ftp\n")
		builder.WriteString("host = " + fmt.Sprint(config["host"]) + "\n")
		builder.WriteString("user = " + fmt.Sprint(config["username"]) + "\n")
		builder.WriteString("pass = " + obscurePassword(fmt.Sprint(secret["password"])) + "\n")
		if port := fmt.Sprint(config["port"]); port != "" {
			builder.WriteString("port = " + port + "\n")
		}
		if tls, _ := config["tls"].(bool); tls {
			builder.WriteString("tls = true\n")
		}
	case "webdav":
		builder.WriteString("type = webdav\nvendor = other\n")
		builder.WriteString("url = " + fmt.Sprint(config["url"]) + "\n")
		builder.WriteString("user = " + fmt.Sprint(config["username"]) + "\n")
		builder.WriteString("pass = " + obscurePassword(fmt.Sprint(secret["password"])) + "\n")
	case "local", "nfs":
		builder.WriteString("type = local\n")
	case "google-drive":
		account := fmt.Sprint(secret["serviceAccount"])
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
	remotePath := strings.TrimPrefix(fmt.Sprint(config["path"]), "/")
	if typ == "s3" {
		bucket := strings.Trim(fmt.Sprint(config["bucket"]), "/")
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
	out, err := exec.Command("rclone", "obscure", value).Output()
	if err != nil {
		return value
	}
	return strings.TrimSpace(string(out))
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

// backupDestination runs one action against a destination: test, delete, or upload (the default).
func backupDestination(payload map[string]any) (map[string]any, error) {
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
		host := fmt.Sprint(config["host"])
		user := fmt.Sprint(config["username"])
		remotePath := fmt.Sprint(config["path"])
		key := fmt.Sprint(secret["privateKey"])
		if host == "" || remotePath == "" {
			return nil, errors.New("rsync host and path are required")
		}
		dir, err := os.MkdirTemp("/var/lib/otono-agent", "rsync-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)
		args := []string{"-az", "--delete"}
		if key != "" {
			keyPath := filepath.Join(dir, "id_key")
			if err := os.WriteFile(keyPath, []byte(key), 0600); err != nil {
				return nil, err
			}
			port := fmt.Sprint(config["port"])
			if port == "" {
				port = "22"
			}
			args = append(args, "-e", fmt.Sprintf("ssh -i %s -p %s -o BatchMode=yes -o StrictHostKeyChecking=accept-new", keyPath, port))
		}
		target := host + ":" + remotePath
		if user != "" {
			target = user + "@" + target
		}
		if action == "delete" {
			remote, err := rsyncDeletePath(str(payload, "remotePath"), remotePath)
			if err != nil {
				return nil, err
			}
			sshArgs := []string{"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new"}
			if key != "" {
				sshArgs = append([]string{"-i", filepath.Join(dir, "id_key")}, sshArgs...)
			}
			sshArgs = append(sshArgs, target[:strings.Index(target, ":")], "rm", "-rf", "--", remote)
			if out, err := exec.Command("ssh", sshArgs...).CombinedOutput(); err != nil {
				return nil, fmt.Errorf("rsync remote delete: %s", strings.TrimSpace(string(out)))
			}
			return map[string]any{"deleted": true, "remotePath": remote}, nil
		}
		if action == "test" {
			sshArgs := []string{"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new"}
			if key != "" {
				sshArgs = append([]string{"-i", filepath.Join(dir, "id_key")}, sshArgs...)
			}
			sshArgs = append(sshArgs, target[:strings.Index(target, ":")], "true")
			if out, err := exec.Command("ssh", sshArgs...).CombinedOutput(); err != nil {
				return nil, fmt.Errorf("rsync ssh test: %s", strings.TrimSpace(string(out)))
			}
			return map[string]any{"ok": true}, nil
		}
		local := str(payload, "path")
		if !strings.HasPrefix(local, "/var/backups/otono/") {
			return nil, errors.New("local path is outside backup storage")
		}
		source := local + "/"
		if info, err := os.Stat(local); err == nil && !info.IsDir() {
			source = local
		}
		args = append(args, source, target+"/"+filepath.Base(local))
		if out, err := exec.Command("rsync", args...).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("rsync upload: %s", strings.TrimSpace(string(out)))
		}
		return map[string]any{"remotePath": target + "/" + filepath.Base(local)}, nil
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
		folder, cleanup, err := localDestination(typ, config)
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
		// A stored path of a local or NFS destination must stay inside its folder.
		if (typ == "local" || typ == "nfs") && (!strings.HasPrefix(remotePath, remote+"/") || strings.Contains(remotePath, "..")) {
			return nil, errors.New("remotePath is outside the destination folder")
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
	local := str(payload, "path")
	if !strings.HasPrefix(local, "/var/backups/otono/") {
		return nil, errors.New("local path is outside backup storage")
	}
	// copyto names the target file itself; copy takes a target folder.
	remote = strings.TrimSuffix(remote, "/") + "/" + filepath.Base(local)
	command := "copy"
	if info, err := os.Stat(local); err == nil && !info.IsDir() {
		command = "copyto"
	}
	if out, err := exec.Command("rclone", "--config", configPath, command, local, remote).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("rclone upload: %s", strings.TrimSpace(string(out)))
	}
	return map[string]any{"remotePath": remote}, nil
}

var _ = strconv.Itoa

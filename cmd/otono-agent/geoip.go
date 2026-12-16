package main

// GeoIP country database download (DB-IP lite, MMDB format).

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"otonopanel/v3/internal/geoip"
)

// geoipUpdate downloads this month's database from download.db-ip.com, validates it and
// replaces the old file with a rename.
func geoipUpdate(payload map[string]any) (map[string]any, error) {
	url := str(payload, "url")
	if url == "" {
		url = "https://download.db-ip.com/free/dbip-country-lite-" + time.Now().UTC().Format("2006-01") + ".mmdb.gz"
	}
	if !strings.HasPrefix(url, "https://download.db-ip.com/") {
		return nil, errors.New("GeoIP source must be download.db-ip.com")
	}
	dir := "/var/lib/otono/geoip"
	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, err
	}
	_ = os.Chmod(dir, 0750)
	_ = exec.Command("chown", "root:otono", dir).Run()
	client := &http.Client{Timeout: 10 * time.Minute}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download: HTTP %d", resp.StatusCode)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	temp, err := os.CreateTemp(dir, ".geoip-*.tmp")
	if err != nil {
		return nil, err
	}
	tempName := temp.Name()
	defer os.Remove(tempName)
	if _, err := io.Copy(temp, gz); err != nil {
		temp.Close()
		return nil, err
	}
	if err := temp.Close(); err != nil {
		return nil, err
	}
	target := filepath.Join(dir, "dbip-country-lite.mmdb")
	if err := geoip.Validate(tempName); err != nil {
		return nil, fmt.Errorf("invalid MMDB: %w", err)
	}
	_ = os.Chmod(tempName, 0644)
	if err := os.Rename(tempName, target); err != nil {
		return nil, err
	}
	_ = exec.Command("chown", "root:otono", target).Run()
	_ = os.WriteFile(filepath.Join(dir, "source.txt"), []byte(url+"\n"), 0644)
	return map[string]any{"path": target, "url": url, "updated": time.Now().UTC().Format(time.RFC3339)}, nil
}

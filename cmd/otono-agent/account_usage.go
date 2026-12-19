// Disk space and web traffic of one account, for the limits of its package.

package main

import (
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// accountMeasure is the op account.measure: the disk space of the home, of mailboxes kept outside
// it and of the databases, and the bytes each site sent per day since a day.
// shortcut: only web traffic the Apache or LiteSpeed log has; FTP, mail, NGINX-engine sites and
// pages NGINX serves from its cache are not counted. Add their logs when a plan bills for them.
func accountMeasure(payload map[string]any) (map[string]any, error) {
	home, err := cleanManagedHome(str(payload, "homeDir"))
	if err != nil {
		return nil, err
	}
	since, err := time.ParseInLocation("2006-01-02", str(payload, "since"), time.Local)
	if err != nil {
		return nil, errors.New("invalid day")
	}
	diskKB, err := folderKB(home)
	if err != nil {
		return nil, fmt.Errorf("measure the home: %w", err)
	}
	mailDomains := map[string]bool{}
	for _, d := range stringList(payload["mailDomains"]) {
		mailDomains[strings.ToLower(d)] = true
	}
	raw, _ := os.ReadFile(dovecotUsersFile)
	for _, line := range strings.Split(string(raw), "\n") {
		email, _, _ := strings.Cut(line, ":")
		_, domain, _ := strings.Cut(email, "@")
		_, _, maildir, _, ok := mailUserFields(line)
		if !ok || !mailDomains[domain] || !filepath.IsAbs(maildir) || strings.HasPrefix(filepath.Clean(maildir)+"/", home+"/") {
			continue // in the home: counted with it
		}
		if kb, err := folderKB(maildir); err == nil {
			diskKB += kb
		}
	}
	names := []string{}
	for _, db := range stringList(payload["databases"]) {
		if !dbIdentRE.MatchString(db) {
			return nil, errors.New("invalid database name")
		}
		names = append(names, "'"+db+"'")
	}
	if len(names) > 0 {
		out, err := outFor(2*time.Minute, "mysql", "-uroot", "-N", "-B", "-e",
			"SELECT CAST(COALESCE(SUM(data_length+index_length),0)/1024 AS UNSIGNED) FROM information_schema.TABLES WHERE table_schema IN ("+strings.Join(names, ",")+")")
		if err != nil {
			return nil, errors.New("cannot measure the databases")
		}
		kb, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
		if err != nil {
			return nil, errors.New("cannot measure the databases")
		}
		diskKB += kb
	}
	traffic := map[string]map[string]int64{}
	for _, domain := range stringList(payload["domains"]) {
		days, err := siteTraffic(strings.ToLower(domain), since)
		if err != nil {
			return nil, err
		}
		if len(days) > 0 {
			traffic[strings.ToLower(domain)] = days
		}
	}
	return map[string]any{"diskMb": (diskKB + 1023) / 1024, "traffic": traffic}, nil
}

// folderKB measures a folder at the lowest priority, so counting does not slow the sites down.
// -P and -x: no link and no other file system is followed.
func folderKB(dir string) (int64, error) {
	out, err := outFor(90*time.Minute, "nice", "-n", "19", "ionice", "-c", "3", "du", "-s", "-k", "-x", "-P", "--", dir)
	// du fails when a file goes away while it counts, but prints the sum of the rest.
	f := strings.Fields(string(out))
	if len(f) == 0 {
		return 0, fmt.Errorf("du: %v", err)
	}
	return strconv.ParseInt(f[0], 10, 64)
}

// siteTraffic adds up the bytes a site sent per day, from since on, in its access log and the
// rotated copies written to since then.
func siteTraffic(domain string, since time.Time) (map[string]int64, error) {
	files, err := rawLogFiles(domain)
	if err != nil {
		return nil, err
	}
	days := map[string]int64{}
	for name, info := range files {
		if info.ModTime().Before(since) {
			continue
		}
		file, err := os.Open(filepath.Join("/var/log/httpd", name))
		if err != nil {
			continue // rotated away since the listing
		}
		var reader io.Reader = file
		if strings.HasSuffix(name, ".gz") {
			if reader, err = gzip.NewReader(file); err != nil {
				file.Close()
				continue
			}
		}
		addTraffic(reader, since, days)
		file.Close()
	}
	return days, nil
}

// addTraffic adds the bytes of every log line of a day from since to today.
func addTraffic(reader io.Reader, since time.Time, days map[string]int64) {
	first, today := since.Format("2006-01-02"), time.Now().Format("2006-01-02")
	lines := bufio.NewReaderSize(reader, 64<<10)
	for {
		line, err := lines.ReadSlice('\n')
		if err == nil {
			if day, bytes, ok := trafficLine(string(line)); ok && day >= first && day <= today {
				days[day] += bytes
			}
			continue
		}
		if errors.Is(err, bufio.ErrBufferFull) { // longer than any real request: skip all of it
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = lines.ReadSlice('\n')
			}
			if err == nil {
				continue
			}
		}
		return // the end, or a half-written last line the next count reads
	}
}

// trafficLine reads the day and the size of the answer from one line of a combined log:
// host ident user [02/Jan/2006:15:04:05 -0700] "request" status bytes ...
// The web server writes a quote inside a field as \", so `] "` first stands after the time.
func trafficLine(line string) (string, int64, bool) {
	end := strings.Index(line, `] "`)
	if end < 0 {
		return "", 0, false
	}
	start := strings.LastIndexByte(line[:end], '[')
	if start < 0 || end-start < 12 {
		return "", 0, false
	}
	day, err := time.Parse("02/Jan/2006", line[start+1:start+12])
	if err != nil {
		return "", 0, false
	}
	rest := line[end+3:]
	for i := 0; i < len(rest); i++ {
		if rest[i] == '\\' {
			i++
			continue
		}
		if rest[i] == '"' {
			f := strings.Fields(rest[i+1:])
			if len(f) < 2 {
				return "", 0, false
			}
			bytes, err := strconv.ParseInt(f[1], 10, 64) // "-": no body
			return day.Format("2006-01-02"), bytes, err == nil && bytes >= 0
		}
	}
	return "", 0, false
}

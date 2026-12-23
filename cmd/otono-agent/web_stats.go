package main

// Visitor statistics of a site, counted from its Apache access log on request.

import (
	"bufio"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The quote at the start: OpenLiteSpeed wrote one around each line with the panel's first configs.
var accessLogRe = regexp.MustCompile(`^"?(\S+) \S+ \S+ \[([^\]]+)\] "([^"]*)" ([0-9]{3}) (\S+) "([^"]*)" "([^"]*)"`)

// dailyStat is one day of a site's traffic.
type dailyStat struct {
	Day      string `json:"day"`
	Hits     int    `json:"hits"`
	Visitors int    `json:"visitors"`
	Bytes    int64  `json:"bytes"`
	Status2  int    `json:"status2xx"`
	Status3  int    `json:"status3xx"`
	Status4  int    `json:"status4xx"`
	Status5  int    `json:"status5xx"`
	ips      map[string]bool
}

// shortcut: only the last 256 MB of a log are counted and 100000 different paths and
// referrers, so a log a tenant inflated cannot fill the agent's memory; raise them if a real
// site's month is larger.
const (
	statsLogMax  = 256 << 20
	statsKeysMax = 100000
)

// webStats summarises the last days of a site's access log: hits, visitors, bytes and
// status codes per day, top paths and referrers.
func webStats(payload map[string]any) (map[string]any, error) {
	domain := strings.ToLower(str(payload, "domain"))
	if !domainRE.MatchString(domain) {
		return nil, errors.New("invalid domain")
	}
	days := intValue(payload, "days", 30)
	if days < 1 || days > 90 {
		days = 30
	}
	safe := strings.ReplaceAll(domain, ".", "_")
	candidates := []string{
		filepath.Join("/var/log/httpd", "otono-"+safe+"-access.log"),
		filepath.Join("/var/log/httpd", domain+"-access.log"),
		filepath.Join("/var/log/httpd", domain+"_access.log"),
	}
	logPath := ""
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
			logPath = candidate
			break
		}
	}
	if logPath == "" {
		return nil, errors.New("access log not found")
	}
	file, err := os.Open(logPath)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if info, err := file.Stat(); err == nil && info.Size() > statsLogMax {
		// The cut first line does not match accessLogRe.
		if _, err := file.Seek(-statsLogMax, io.SeekEnd); err != nil {
			return nil, err
		}
	}
	count := func(values map[string]int, key string) {
		if len(key) > 120 {
			key = key[:120]
		}
		if _, ok := values[key]; ok || len(values) < statsKeysMax {
			values[strings.Clone(key)]++
		}
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -days)
	byDay := map[string]*dailyStat{}
	paths := map[string]int{}
	referrers := map[string]int{}
	statuses := map[string]int{}
	totalHits, totalBytes := 0, int64(0)
	visitors := map[string]bool{}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(nil, 1<<20)
	for scanner.Scan() {
		m := accessLogRe.FindStringSubmatch(scanner.Text())
		if len(m) != 8 {
			continue
		}
		at, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[2])
		if err != nil {
			continue
		}
		if at.Before(cutoff) {
			continue
		}
		status, _ := strconv.Atoi(m[4])
		bytes, _ := strconv.ParseInt(m[5], 10, 64)
		day := at.UTC().Format("2006-01-02")
		stat := byDay[day]
		if stat == nil {
			stat = &dailyStat{Day: day, ips: map[string]bool{}}
			byDay[day] = stat
		}
		stat.Hits++
		stat.Bytes += bytes
		totalHits++
		totalBytes += bytes
		ip := strings.Clone(m[1]) // m points into the whole line
		stat.ips[ip] = true
		visitors[ip] = true
		switch status / 100 {
		case 2:
			stat.Status2++
		case 3:
			stat.Status3++
		case 4:
			stat.Status4++
		case 5:
			stat.Status5++
		}
		statuses[strconv.Itoa(status)]++
		request := strings.Fields(m[3])
		path := "/"
		if len(request) >= 2 {
			path = request[1]
		}
		count(paths, path)
		if m[6] != "-" && m[6] != "" {
			count(referrers, m[6])
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	dayItems := []map[string]any{}
	keys := make([]string, 0, len(byDay))
	for key := range byDay {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		stat := byDay[key]
		dayItems = append(dayItems, map[string]any{"day": stat.Day, "hits": stat.Hits, "visitors": len(stat.ips), "bytes": stat.Bytes, "status2xx": stat.Status2, "status3xx": stat.Status3, "status4xx": stat.Status4, "status5xx": stat.Status5})
	}
	return map[string]any{
		"domain": domain, "logPath": logPath, "days": days,
		"total": map[string]any{"hits": totalHits, "visitors": len(visitors), "bytes": totalBytes},
		"daily": dayItems, "topPaths": topCounts(paths, 20), "topReferrers": topCounts(referrers, 10), "statuses": statuses,
	}, nil
}

// topCounts returns the limit most frequent values.
func topCounts(values map[string]int, limit int) []map[string]any {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return values[keys[i]] > values[keys[j]] })
	if len(keys) > limit {
		keys = keys[:limit]
	}
	items := []map[string]any{}
	for _, key := range keys {
		items = append(items, map[string]any{"value": key, "count": values[key]})
	}
	return items
}

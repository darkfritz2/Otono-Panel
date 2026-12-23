package main

// Server administration: services, processes, hostname, resolvers, name servers and extra
// IP addresses.

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var unitNameRE = regexp.MustCompile(`^[a-zA-Z0-9@._-]+$`)

var managedUnits = map[string]bool{
	"nginx": true, "httpd": true, "mariadb": true, "mysqld": true,
	"postfix": true, "dovecot": true, "pure-ftpd": true, "named": true,
	"php-fpm": true, "crond": true, "firewalld": true, "radicale": true,
	"otonod": true, "otono-agent": true, "csf": true, "lfd": true, olsUnit: true,
}

// serviceList reports the state of the managed units installed here. "used" is false for one that
// is off because the server does not need it (the web server or firewall not chosen): it must not
// look like a service that is down.
func serviceList() (map[string]any, error) {
	items, seen, csf := []map[string]any{}, map[string]bool{}, csfActive()
	for unit := range managedUnits {
		out, err := exec.Command("systemctl", "show", "-p", "Id", "-p", "LoadState", "-p", "ActiveState", "-p", "UnitFileState", unit).Output()
		if err != nil {
			return nil, fmt.Errorf("systemctl show %s: %w", unit, err)
		}
		state := map[string]string{}
		for _, line := range strings.Split(string(out), "\n") {
			key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
			state[key] = value
		}
		name := strings.TrimSuffix(state["Id"], ".service") // mysqld is another name of mariadb
		if state["LoadState"] == "not-found" || seen[name] {
			continue
		}
		seen[name] = true
		items = append(items, map[string]any{"name": name, "active": state["ActiveState"], "enabled": state["UnitFileState"],
			"used": serviceUsed(name, state["ActiveState"], state["UnitFileState"], csf)})
	}
	sort.Slice(items, func(i, j int) bool { return items[i]["name"].(string) < items[j]["name"].(string) })
	return map[string]any{"items": items}, nil
}

// serviceUsed: a unit that is stopped and also not set to start is off on purpose. The firewalls go
// by the chosen one instead, so a server whose firewall is off still shows it as inactive.
func serviceUsed(unit, active, file string, csf bool) bool {
	switch unit {
	case "firewalld":
		return !csf
	case "csf", "lfd":
		return csf
	}
	return active != "inactive" || file != "disabled" && file != "masked"
}

// serviceAction starts, stops, restarts or reloads one of the managed units.
func serviceAction(payload map[string]any) (map[string]any, error) {
	unit := str(payload, "unit")
	action := str(payload, "action")
	if !managedUnits[unit] || !unitNameRE.MatchString(unit) {
		return nil, errors.New("unit is not managed")
	}
	if action != "start" && action != "stop" && action != "restart" && action != "reload" {
		return nil, errors.New("invalid service action")
	}
	// Two firewalls at once would lock people out; the Firewall page switches between them.
	if (action == "start" || action == "restart") && !serviceUsed(unit, "active", "", csfActive()) {
		return nil, fmt.Errorf("%s is not the firewall of this server: switch on the Firewall page", unit)
	}
	if out, err := exec.Command("systemctl", action, unit).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("systemctl %s: %s", action, strings.TrimSpace(string(out)))
	}
	active, _ := exec.Command("systemctl", "is-active", unit).Output()
	return map[string]any{"unit": unit, "action": action, "active": strings.TrimSpace(string(active))}, nil
}

// dbUnit is the MariaDB unit of this server (mariadb, or mysqld on older setups).
func dbUnit() string {
	if out, _ := exec.Command("systemctl", "cat", "mariadb.service").Output(); len(out) > 0 {
		return "mariadb"
	}
	return "mysqld"
}

// dbStatus is the "db.status" operation for the panel's recovery mode (api/recovery.go):
// the MariaDB unit's state, its last log lines, free disk and memory. No input.
func dbStatus() (map[string]any, error) {
	unit := dbUnit()
	active, _ := exec.Command("systemctl", "is-active", unit).Output()
	logOut, _ := runFor(15*time.Second, "journalctl", "-u", unit, "-n", "40", "--no-pager", "-o", "short-iso")
	lines := strings.Split(strings.TrimSpace(logOut), "\n")
	// MariaDB's own error log says why it stopped (disk full, a crashed table).
	// tail reads only the end of a log that may be large; the path is fixed and root-owned.
	if out, err := runFor(15*time.Second, "tail", "-n", "30", "/var/log/mariadb/mariadb.log"); err == nil && strings.TrimSpace(out) != "" {
		lines = append(append(lines, "--- /var/log/mariadb/mariadb.log"), strings.Split(strings.TrimSpace(out), "\n")...)
	}
	disk := []map[string]any{}
	for _, p := range []string{"/", "/var/lib/mysql", "/tmp"} {
		var st syscall.Statfs_t
		if syscall.Statfs(p, &st) != nil || st.Blocks == 0 {
			continue
		}
		size, free := st.Blocks*uint64(st.Bsize), st.Bavail*uint64(st.Bsize)
		disk = append(disk, map[string]any{"path": p, "size": humanBytes(int64(size)), "free": humanBytes(int64(free)), "used": 100 - free*100/size})
	}
	memory := ""
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, l := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(l, "MemTotal:") || strings.HasPrefix(l, "MemAvailable:") || strings.HasPrefix(l, "SwapFree:") {
				memory += strings.Join(strings.Fields(l), " ") + "\n"
			}
		}
	}
	return map[string]any{"unit": unit, "active": strings.TrimSpace(string(active)), "log": lines, "disk": disk, "memory": memory}, nil
}

// dbService is the "db.service" operation: {action: start|restart} for MariaDB only.
func dbService(payload map[string]any) (map[string]any, error) {
	action := str(payload, "action")
	if action != "start" && action != "restart" {
		return nil, errors.New("action must be start or restart")
	}
	unit := dbUnit()
	// --no-block: crash recovery can take minutes; the console follows the state instead.
	out, err := runFor(time.Minute, "systemctl", "--no-block", action, unit)
	active, _ := exec.Command("systemctl", "is-active", unit).Output()
	if err != nil {
		return nil, fmt.Errorf("systemctl %s %s: %s", action, unit, lastLines(out, 3))
	}
	return map[string]any{"unit": unit, "active": strings.TrimSpace(string(active))}, nil
}

// processList returns the busiest processes, by CPU.
func processList(payload map[string]any) (map[string]any, error) {
	limit := intValue(payload, "limit", 80)
	if limit < 1 || limit > 300 {
		limit = 80
	}
	out, err := exec.Command("ps", "-eo", "pid,user,pcpu,pmem,comm,args", "--sort=-pcpu").Output()
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	items := []map[string]any{}
	for i, line := range lines {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 1 {
			continue
		}
		items = append(items, map[string]any{"pid": pid, "user": fields[1], "cpu": fields[2], "mem": fields[3], "command": strings.Join(fields[4:], " ")})
		if len(items) >= limit {
			break
		}
	}
	return map[string]any{"items": items}, nil
}

// processKill sends TERM or KILL to one process.
func processKill(payload map[string]any) (map[string]any, error) {
	pid := intValue(payload, "pid", 0)
	signal := strings.ToUpper(str(payload, "signal"))
	if pid <= 1 || pid > 4194304 {
		return nil, errors.New("invalid pid")
	}
	sig := "-TERM"
	if signal == "KILL" {
		sig = "-KILL"
	} else if signal != "" && signal != "TERM" {
		return nil, errors.New("signal must be TERM or KILL")
	}
	if out, err := exec.Command("kill", sig, strconv.Itoa(pid)).CombinedOutput(); err != nil {
		return nil, errors.New(strings.TrimSpace(string(out)))
	}
	return map[string]any{"pid": pid, "signal": signal}, nil
}

// readResolvers returns the name servers of /etc/resolv.conf.
func readResolvers() []string {
	file, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer file.Close()
	out := []string{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 2 && fields[0] == "nameserver" {
			out = append(out, fields[1])
		}
	}
	return out
}

// readServerIPs lists the IPv4 addresses of every interface.
func readServerIPs() []map[string]string {
	out, _ := exec.Command("ip", "-o", "-4", "addr", "show").Output()
	items := []map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		iface := strings.TrimSuffix(fields[1], ":")
		addr := strings.Split(fields[3], "/")[0]
		items = append(items, map[string]string{"interface": iface, "address": addr})
	}
	return items
}

// networkInfo reports hostname, resolvers, addresses and the panel's name servers.
func networkInfo() (map[string]any, error) {
	host, _ := os.Hostname()
	fqdn, _ := exec.Command("hostname", "-f").Output()
	nameservers := []string{}
	if raw, err := os.ReadFile("/etc/otono/nameservers"); err == nil {
		nameservers = strings.Fields(string(raw))
	}
	interfaces := []string{}
	if list, err := net.Interfaces(); err == nil {
		for _, i := range list {
			interfaces = append(interfaces, i.Name)
		}
	}
	return map[string]any{"hostname": host, "fqdn": strings.TrimSpace(string(fqdn)), "resolvers": readResolvers(), "addresses": readServerIPs(), "interfaces": interfaces, "nameservers": nameservers}, nil
}

// networkHostname sets the hostname and maps it to the first non-loopback IPv4 in /etc/hosts.
func networkHostname(payload map[string]any) (map[string]any, error) {
	host := strings.ToLower(strings.TrimSpace(str(payload, "hostname")))
	if !domainRE.MatchString(host) || len(host) > 253 {
		return nil, errors.New("invalid hostname")
	}
	if out, err := exec.Command("hostnamectl", "set-hostname", host).CombinedOutput(); err != nil {
		return nil, errors.New(strings.TrimSpace(string(out)))
	}
	notes := []string{}
	// /etc/hosts maps the name to the first public IPv4, so `hostname -f` and mail HELO use it.
	addr := ""
	for _, ip := range readServerIPs() {
		if a, err := netip.ParseAddr(ip["address"]); err == nil && !a.IsLoopback() && !a.IsLinkLocalUnicast() {
			addr = a.String()
			break
		}
	}
	if addr != "" {
		if raw, err := os.ReadFile("/etc/hosts"); err == nil {
			kept := []string{}
			for _, line := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
				if !strings.HasSuffix(line, "# otono-hostname") {
					kept = append(kept, line)
				}
			}
			kept = append(kept, addr+" "+host+" "+strings.SplitN(host, ".", 2)[0]+" # otono-hostname")
			if err := writeKeepingOwner("/etc/hosts", []byte(strings.Join(kept, "\n")+"\n")); err != nil {
				notes = append(notes, "/etc/hosts not updated: "+err.Error())
			}
			_ = exec.Command("restorecon", "/etc/hosts").Run()
		}
	} else {
		notes = append(notes, "no public IPv4 found, /etc/hosts not updated")
	}
	if unitActive("postfix") {
		_ = exec.Command("systemctl", "reload", "postfix").Run()
	}
	return map[string]any{"hostname": host, "notes": notes}, nil
}

// networkResolvers replaces /etc/resolv.conf with the given name servers.
func networkResolvers(payload map[string]any) (map[string]any, error) {
	raw, _ := payload["resolvers"].([]any)
	resolvers := []string{}
	for _, value := range raw {
		addr, err := netip.ParseAddr(strings.TrimSpace(fmt.Sprint(value)))
		if err != nil || addr.Zone() != "" { // a zone may hold any text, line breaks too
			return nil, errors.New("invalid resolver address")
		}
		resolvers = append(resolvers, addr.String())
		if len(resolvers) > 4 {
			break
		}
	}
	if len(resolvers) == 0 {
		return nil, errors.New("at least one resolver is required")
	}
	content := "# Managed by Otono Panel\n" + func() string {
		out := ""
		for _, ip := range resolvers {
			out += "nameserver " + ip + "\n"
		}
		return out
	}()
	temp, err := os.CreateTemp("/etc", "resolv.conf.otono-*")
	if err != nil {
		return nil, err
	}
	name := temp.Name()
	_ = temp.Chmod(0644)
	_, werr := temp.WriteString(content)
	if cerr := temp.Close(); werr != nil || cerr != nil {
		_ = os.Remove(name) // a full disk: keep the resolv.conf the server has
		return nil, errors.Join(werr, cerr)
	}
	if err := renameSynced(name, "/etc/resolv.conf"); err != nil {
		_ = os.Remove(name)
		return nil, err
	}
	return map[string]any{"resolvers": resolvers}, nil
}

// networkNameservers stores the name servers the panel puts into new DNS zones.
func networkNameservers(payload map[string]any) (map[string]any, error) {
	raw, _ := payload["nameservers"].([]any)
	servers := []string{}
	for _, value := range raw {
		host := strings.ToLower(strings.TrimSpace(fmt.Sprint(value)))
		if !domainRE.MatchString(host) {
			return nil, errors.New("invalid nameserver hostname")
		}
		servers = append(servers, host)
	}
	// No name: new zones get ns1 and ns2 of their own domain again.
	if len(servers) == 1 || len(servers) > 4 {
		return nil, errors.New("give 2 to 4 nameservers, or none")
	}
	if err := os.MkdirAll("/etc/otono", 0750); err != nil {
		return nil, err
	}
	if err := writeFileSynced("/etc/otono/nameservers", []byte(strings.Join(servers, "\n")+"\n"), 0644); err != nil {
		return nil, err
	}
	return map[string]any{"nameservers": servers}, nil
}

// networkIP adds or removes one address on an interface. The change does not survive a reboot.
func networkIP(payload map[string]any) (map[string]any, error) {
	action := str(payload, "action")
	raw := strings.TrimSpace(str(payload, "address"))
	iface := strings.TrimSpace(str(payload, "interface"))
	// An address alone (127.0.0.2) is a host address (/32, /128); with a prefix length
	// (127.0.0.2/24, 2001:db8::5/64) it is added as given, so the kernel adds its network route.
	var prefix netip.Prefix
	var err error
	if strings.Contains(raw, "/") {
		prefix, err = netip.ParsePrefix(raw)
	} else {
		var addr netip.Addr
		if addr, err = netip.ParseAddr(raw); err == nil {
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
	}
	if err != nil || prefix.Addr().Zone() != "" || !prefix.IsValid() {
		return nil, errors.New("invalid IP address: use 192.0.2.10, 192.0.2.10/24 or 2001:db8::10/64")
	}
	addr := prefix.Addr()
	if iface == "" {
		iface = "lo"
	}
	if !regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,32}$`).MatchString(iface) {
		return nil, errors.New("invalid interface")
	}
	if action == "add" {
		if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
			return nil, errors.New("this address cannot be added to an interface")
		}
		link, err := net.InterfaceByName(iface)
		if err != nil {
			return nil, fmt.Errorf("this server has no interface %s", iface)
		}
		// A prefix also adds a route for its whole network: /0 on eth0 or 203.0.113.5/24 on
		// lo would send the gateway's traffic the wrong way and cut the server off. So a
		// network prefix is allowed only for a network the interface is already on (127/8 on
		// lo); anything else is added as a host address.
		if prefix.Bits() < addr.BitLen() && !(iface == "lo" && prefix.Masked() == netip.MustParsePrefix("127.0.0.0/8")) {
			onNet := false
			if addrs, err := link.Addrs(); err == nil && iface != "lo" {
				for _, a := range addrs {
					if n, ok := a.(*net.IPNet); ok {
						ones, _ := n.Mask.Size()
						if have, ok := netip.AddrFromSlice(n.IP); ok && ones == prefix.Bits() && prefix.Contains(have.Unmap()) {
							onNet = true
						}
					}
				}
			}
			if !onNet {
				return nil, fmt.Errorf("%s is not a network %s is on: add the address alone (without /%d)", prefix.Masked(), iface, prefix.Bits())
			}
		}
	}
	cidr := prefix.String()
	switch action {
	case "add":
		args := []string{"addr", "add", cidr, "dev", iface}
		if addr.Is6() {
			args = append(args, "nodad")
			if payload["keepSource"] == true {
				// Linux prefers the newest IPv6 address for outgoing connections. Mail would leave from
				// it before its PTR and SPF records are ready. This way it only answers.
				args = append(args, "preferred_lft", "0")
			}
		}
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("ip add: %s", strings.TrimSpace(string(out)))
		}
	case "remove":
		if out, err := exec.Command("ip", "addr", "del", cidr, "dev", iface).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("ip del: %s", strings.TrimSpace(string(out)))
		}
	default:
		return nil, errors.New("invalid IP action")
	}
	return map[string]any{"address": cidr, "ip": addr.String(), "interface": iface, "action": action}, nil
}

// driftFacts is the op drift.facts: what this node has, for the panel to compare with its
// database (worker drift.check). Read-only: names only, nothing is changed.
func driftFacts(map[string]any) (map[string]any, error) {
	names := func(dir, prefix, suffix string, valid func(string) bool) []string {
		out := []string{}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return out
		}
		for _, e := range entries {
			n := e.Name()
			if !strings.HasPrefix(n, prefix) || !strings.HasSuffix(n, suffix) {
				continue
			}
			n = strings.TrimSuffix(strings.TrimPrefix(n, prefix), suffix)
			if valid(n) {
				out = append(out, n)
			}
		}
		return out
	}
	// A terminated account keeps its folder as a record (account.conf status=terminated).
	accounts := names("/etc/otono/accounts", "", "", func(n string) bool {
		if !usernameRE.MatchString(n) {
			return false
		}
		conf, err := os.ReadFile(filepath.Join("/etc/otono/accounts", n, "account.conf"))
		return err != nil || !strings.Contains("\n"+string(conf), "\nstatus=terminated")
	})
	users := map[string]bool{}
	for _, n := range accounts {
		if _, err := user.Lookup(n); err == nil {
			users[n] = true
		}
	}
	// Vhost files are otono-<domain with dots as underscores>.conf (site.apply).
	sites := []string{}
	for _, n := range names("/etc/httpd/conf.d", "otono-", ".conf", func(n string) bool { return n != "autoconfig" && !strings.Contains(n, ".") }) {
		if d := strings.ReplaceAll(n, "_", "."); domainRE.MatchString(d) {
			sites = append(sites, d)
		}
	}
	zones := names("/var/named/otono", "", ".zone", func(n string) bool { return domainRE.MatchString(n) })
	mail := []string{}
	if raw, err := os.ReadFile("/etc/postfix/otono-domains"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if f := strings.Fields(line); len(f) > 0 && domainRE.MatchString(f[0]) {
				mail = append(mail, strings.ToLower(f[0]))
			}
		}
	}
	userList := []string{}
	for n := range users {
		userList = append(userList, n)
	}
	facts := map[string]any{"accounts": accounts, "systemUsers": userList, "zones": zones, "mailDomains": mail}
	if currentStack() != "openlitespeed" { // OpenLiteSpeed keeps its own vhost files
		facts["sites"] = sites
	}
	return facts, nil
}

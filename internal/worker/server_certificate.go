// The certificate for the own host name of the servers beside the panel's: their mail needs one
// before it offers ports 465 and 587 (agent mail_tls.go). docs/REMOTE_NODES.md

package worker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"otonopanel/v3/internal/agent"
	"otonopanel/v3/internal/store"
)

var serverNameRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

// lookupHost is replaced in tests.
var lookupHost = net.LookupHost

// lookupDNS asks DNS only: the panel's own name is in /etc/hosts, which net.LookupHost reads first.
var lookupDNS = func(host string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ips := []string{}
	for _, kind := range []string{"A", "AAAA"} {
		out, err := exec.CommandContext(ctx, "dig", "+short", "+time=3", "+tries=2", host, kind).Output()
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Fields(string(out)) {
			if addr, err := netip.ParseAddr(line); err == nil { // the other lines are names of a CNAME
				ips = append(ips, addr.String())
			}
		}
	}
	return ips, nil
}

// carrierNAT is the range providers use behind their own NAT (RFC 6598).
var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

// PublicAddress is a server's address as DNS may name it, or "" for an internal or unknown one.
func PublicAddress(address string) string {
	addr, err := netip.ParseAddr(address)
	if err != nil || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || carrierNAT.Contains(addr.Unmap()) {
		return ""
	}
	return addr.String()
}

// ServerCertificate asks another server for its host name and whether its mail has a
// certificate for it. The error says, for the administrator, why none can be issued yet.
func ServerCertificate(st *store.Store, a agent.Client, id int64) (host string, valid bool, err error) {
	var name, endpoint, address, known string
	if err := st.DB.QueryRow("SELECT name,endpoint,address,hostname FROM nodes WHERE id=? AND is_local=0 AND role<>'dns' AND status<>'joining'", id).Scan(&name, &endpoint, &address, &known); err != nil {
		return "", false, errors.New("this server is not in the panel any more")
	}
	res, err := a.Call(endpoint, "mail.tls", map[string]any{})
	if err != nil {
		return "", false, fmt.Errorf("%s: %w", name, err)
	}
	host, _ = res["hostname"].(string)
	host = strings.ToLower(host)
	address = PublicAddress(address) // servers may join over an internal network
	at := address
	if at == "" {
		at = "the server's public address"
	}
	if public, _ := res["hostnamePublic"].(bool); !public || len(host) > 253 || !serverNameRE.MatchString(host) {
		return host, false, fmt.Errorf("%s has no public host name (%q): point a name such as server2.example.com at %s, then run on that server: hostnamectl set-hostname server2.example.com", name, host, at)
	}
	main, _ := res["main"].(map[string]any)
	valid = main["automatic"] == true && main["coversHostname"] == true
	if !valid {
		if address == "" {
			return host, false, nil // nothing to compare with: the CA finds out
		}
		// A CA limits failed checks.
		if ips, err := lookupHost(host); err != nil || !slices.Contains(ips, address) {
			return host, false, fmt.Errorf("%s does not point at %s yet: add that DNS record, wait until it is known, and try again", host, address)
		}
	}
	// Renamed since it joined. Only a name that works: links to that server use it (phpMyAdmin).
	if host != known {
		_, _ = st.DB.Exec("UPDATE nodes SET hostname=? WHERE id=?", host, id)
	}
	return host, valid, nil
}

// QueueHostnameCertificate queues the certificate of a server's host name (node 0: the
// panel's own). false: one is already on its way for that server.
func QueueHostnameCertificate(st *store.Store, node int64) (bool, error) {
	res, err := st.DB.Exec(`INSERT INTO jobs(type,status,payload) SELECT 'ssl.hostname','queued',JSON_OBJECT('nodeId',?) FROM DUAL
		WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE type='ssl.hostname' AND status IN ('queued','running') AND COALESCE(JSON_VALUE(payload,'$.nodeId'),0)=?)`, node, node)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// QueueServerCertificates queues a certificate for each server in where that has a public name
// and none yet. Part of AutoSSL: nothing happens while that is off, or with a test CA, whose
// certificate mail would not take. At most one try a day for each server.
func QueueServerCertificates(st *store.Store, a agent.Client, where string, args ...any) {
	var enabled, staging bool
	if st.DB.QueryRow("SELECT enabled,staging FROM ssl_settings WHERE id=1").Scan(&enabled, &staging) != nil || !enabled || staging {
		return
	}
	nodes, err := otherServers(st, where, args...)
	if err != nil {
		log.Printf("certificates of the other servers: %v", err)
		return
	}
	for _, n := range nodes {
		_, valid, err := ServerCertificate(st, a, n.id)
		if err != nil {
			log.Printf("mail certificate: %v", err)
			continue
		}
		var tried int
		_ = st.DB.QueryRow("SELECT COUNT(*) FROM jobs WHERE type='ssl.hostname' AND JSON_VALUE(payload,'$.nodeId')=? AND created_at > DATE_SUB(NOW(3), INTERVAL 1 DAY)", n.id).Scan(&tried)
		if valid || tried > 0 {
			continue
		}
		if _, err := QueueHostnameCertificate(st, n.id); err != nil {
			log.Printf("mail certificate of %s: %v", n.name, err)
		}
	}
}

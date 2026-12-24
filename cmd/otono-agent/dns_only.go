// A server of the panel that only answers DNS: a name server and this agent, no web server, PHP,
// mail or databases. join.sh leaves the mark when the panel says so.

package main

import "errors"

var dnsOnlyMark = "/etc/otono/dns-only"

func dnsOnly() bool { return fileExists(dnsOnlyMark) }

// dnsOnlyOps is all that the panel may ask of such a server. The rest would set up half of a service
// that is not there, so a mistake in the panel must fail here.
var dnsOnlyOps = map[string]bool{
	"node.ping": true, "node.update": true, "node.csr": true, "node.cert": true,
	"panel.update.status": true, "metrics.snapshot": true, "server.logs": true,
	"dns.public": true, "dns.cluster.info": true, "dns.cluster.follow": true,
	"os.updates": true, "os.update": true, "os.reboot": true,
}

func dnsOnlyDenied(op string) error {
	if dnsOnlyOps[op] || !dnsOnly() {
		return nil
	}
	return errors.New("this server only answers DNS: it has no websites, mail or databases")
}

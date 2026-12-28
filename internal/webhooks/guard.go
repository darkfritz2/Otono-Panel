package webhooks

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// AllowLocal says whether a webhook may go to this machine or a private network. otonod sets it
// from the tweak webhooks.allow_local; off, the panel cannot be used to reach services that only
// listen inside (a database, another panel's agent, a cloud's metadata address).
var AllowLocal = func() bool { return false }

// ErrLocalTarget is what a delivery to a refused address fails with.
var ErrLocalTarget = errors.New("the address is local or private: allow it under Tweak settings (Webhooks to local addresses) first")

// inside: ranges that are not the public Internet and that netip's own checks do not name.
var inside = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier NAT, also used inside clouds
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), // NAT64: an IPv4 address in disguise
}

// localAddr reports whether addr is this machine, a private or link-local network (169.254.169.254,
// the metadata address, is one), or otherwise not a public address.
func localAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	for _, p := range inside {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// LocalTarget reports whether host, as written in a URL, plainly names a local address: an IP
// address of that kind, or localhost. A name that only resolves to one is caught when the
// connection is made (guardDial), which is the check that counts.
func LocalTarget(host string) bool {
	if AllowLocal() {
		return false
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && localAddr(addr)
}

// guardDial runs for every connection, after the name was resolved: the address checked is the
// one connected to, so a name that changes its answer between check and use does not get by.
func guardDial(_, address string, _ syscall.RawConn) error {
	if AllowLocal() {
		return nil
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil || localAddr(ap.Addr()) {
		return ErrLocalTarget
	}
	return nil
}

// transport is for both clients. No proxy from the environment: the check must see the real target.
var transport = &http.Transport{
	DialContext:           (&net.Dialer{Timeout: 10 * time.Second, Control: guardDial}).DialContext,
	TLSHandshakeTimeout:   10 * time.Second,
	ResponseHeaderTimeout: 10 * time.Second,
	MaxIdleConns:          10,
	IdleConnTimeout:       30 * time.Second,
}

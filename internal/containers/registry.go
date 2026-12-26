package containers

// Private registries: the login an account stores for one, and the rules for its host. Podman pulls
// from the server itself, so a host that leads to a private network, to the server or to another
// server of the panel would let a customer reach what only the server can.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Login is an account's login for one registry.
type Login struct {
	Registry string `json:"registry"` // as RegistryHost returns it
	Username string `json:"username"`
	Password string `json:"password"`
}

// The last part has a letter, so an IP address in any notation is no host name.
var publicHostRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,58}[a-z0-9])$`)

// notPublic are address ranges that are not on the internet and that netip has no method for. The
// last three carry an IPv4 address inside an IPv6 one.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("2002::/16"),
}

// lookupHost is replaced in tests.
var lookupHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// RegistryHost checks the name of a private registry and returns it in the form a login is stored
// under: small letters, without the port 443 (the only one allowed).
func RegistryHost(text string) (string, error) {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(text)), ":443")
	if len(host) > 253 || !publicHostRE.MatchString(host) {
		return "", errors.New("registry: write its public name, for example registry.example.com, without https:// and without a port other than 443")
	}
	switch host[strings.LastIndex(host, ".")+1:] {
	case "localhost", "local", "localdomain", "internal", "lan", "arpa":
		return "", fmt.Errorf("registry: %s is not a public name", host)
	}
	return host, nil
}

// LoginHost is the host whose login an image uses, "" when no login can belong to it.
func LoginHost(image string) string {
	host, err := RegistryHost(Registry(image))
	if err != nil {
		return ""
	}
	return host
}

// Validate checks a login. The user name ends at the first colon in the header that carries both.
func (l Login) Validate() error {
	if host, err := RegistryHost(l.Registry); err != nil {
		return err
	} else if host != l.Registry {
		return errors.New("registry: invalid name")
	}
	control := func(c rune) bool { return c < ' ' || c == 0x7f }
	if l.Username == "" || len(l.Username) > 250 || strings.Contains(l.Username, ":") || strings.ContainsFunc(l.Username, control) {
		return errors.New("user name: 1 to 250 characters on one line, without a colon")
	}
	if l.Password == "" || len(l.Password) > 8000 || strings.ContainsFunc(l.Password, control) {
		return errors.New("password or token: 1 to 8000 characters on one line")
	}
	return nil
}

// CheckRegistryAddresses refuses a host that leads anywhere but to the public internet. panel are the
// addresses of the panel's servers; own (or nil) names more of them. One bad address is enough: the
// client may pick any.
//
// shortcut: podman looks the name up again and follows the registry's redirects, so this is no wall
// against a hostile name server; podman runs as the account, whose own programs reach as much. Pull
// through a filtering proxy when accounts are kept from the local network.
func CheckRegistryAddresses(host string, panel []string, own func(netip.Addr) bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addrs, err := lookupHost(ctx, host)
	if err != nil || len(addrs) == 0 {
		return fmt.Errorf("the registry %s has no address in the DNS", host)
	}
	for _, a := range addrs {
		a = a.Unmap().WithZone("")
		if !a.IsGlobalUnicast() || a.IsPrivate() || slices.ContainsFunc(notPublic, func(p netip.Prefix) bool { return p.Contains(a) }) {
			return fmt.Errorf("the registry %s does not lead to a public address", host) // which one would tell what this server's resolver knows
		}
		if own != nil && own(a) || slices.ContainsFunc(panel, func(s string) bool {
			p, err := netip.ParseAddr(strings.TrimSpace(s))
			return err == nil && p.Unmap() == a
		}) {
			return fmt.Errorf("the registry %s leads to a server of this panel", host)
		}
	}
	return nil
}

// AuthFile is the file podman reads the login from, for this image's registry only.
func (l Login) AuthFile(image string) ([]byte, error) {
	if l.Registry == "" || LoginHost(image) != l.Registry {
		return nil, errors.New("this login is for another registry")
	}
	return json.Marshal(map[string]any{"auths": map[string]any{
		Registry(image): map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte(l.Username + ":" + l.Password))}}})
}

package main

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func cards(list ...string) []cardAddress {
	out := []cardAddress{}
	for _, c := range list {
		iface, prefix, _ := strings.Cut(c, " ")
		out = append(out, cardAddress{prefix: netip.MustParsePrefix(prefix), iface: iface})
	}
	return out
}

func addrs(list ...string) []netip.Addr {
	out := []netip.Addr{}
	for _, a := range list {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func TestRemoveProblem(t *testing.T) {
	have := cards("eth0 192.0.2.10/24", "eth0 198.51.100.5/24", "eth0 203.0.113.7/32", "eth0 203.0.113.8/32", "eth0 2001:db8::1/64", "docker0 172.17.0.1/16")
	routes := []ipRoute{
		{Dst: "default", Gateway: "192.0.2.1", Dev: "eth0"},
		{Dst: "192.0.2.0/24", Dev: "eth0", Protocol: "kernel", Source: "192.0.2.10"},
		{Dst: "198.51.100.0/24", Dev: "eth0", Protocol: "kernel", Source: "198.51.100.5"},
		{Type: "local", Dst: "203.0.113.7", Dev: "eth0", Protocol: "kernel", Source: "203.0.113.7"},
	}
	sources := addrs("192.0.2.10")
	yes := func(string) bool { return true }
	check := func(want string, have []cardAddress, routes []ipRoute, promote func(string) bool, remove ...string) {
		t.Helper()
		got := removeProblem(have, routes, sources, addrs(remove...), promote)
		if want == "" && got != "" || !strings.Contains(got, want) {
			t.Errorf("%v: %q, want %q", remove, got, want)
		}
	}
	check("", have, routes, yes, "203.0.113.7")
	check("", have, routes, yes, "203.0.113.7", "198.51.100.5") // the network of the second one goes with it
	check("no address", have, routes, yes)
	check("connections leave from", have, routes, yes, "192.0.2.10")
	check("connections leave from", have, routes, yes, "203.0.113.7", "192.0.2.10")
	check("last address", have, routes, yes, "2001:db8::1")
	check("not on a network card", have, routes, yes, "203.0.113.99")
	// docker0's address does not count as one that is left on eth0.
	check("last address", cards("eth0 203.0.113.7/32", "docker0 172.17.0.1/16"), nil, yes, "203.0.113.7")
	// A neighbour in the same network would lose its way to it.
	check("change that route first", append(have, cards("eth0 198.51.100.6/32")...), routes, yes, "198.51.100.5")
	check("change that route first", have, append(routes, ipRoute{Dst: "10.0.0.0/8", Source: "203.0.113.7"}), yes, "203.0.113.7")
	// A route through a gateway that only this address reaches.
	check("gateway", have, append(routes, ipRoute{Dst: "10.0.0.0/8", Gateway: "198.51.100.1"}), yes, "198.51.100.5")
	// Without promote_secondaries the kernel drops the second address of a network with the first.
	two := append(have, cards("eth0 198.51.100.6/24")...)
	check("promote_secondaries", two, routes[:2], func(string) bool { return false }, "198.51.100.5")
	check("", two, routes[:2], yes, "198.51.100.5")
	dynamic := cards("eth0 192.0.2.10/24", "eth0 203.0.113.7/32")
	dynamic[1].dynamic = true
	check("DHCP", dynamic, nil, yes, "203.0.113.7")
}

func TestNetworkMovePayload(t *testing.T) {
	for _, bad := range []string{"", "1.2.3", "127.0.0.1", "::1", "0.0.0.0", "fe80::1", "224.0.0.1", "fe80::1%eth0", "2001:db8::1%a;reboot", "::ffff:1.2.3.4", "1.2.3.4/24", "1.2.3.4; id"} {
		if _, err := payloadAddrs([]any{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	pair := func(from, to any) error {
		_, err := payloadPairs(map[string]any{"pairs": []any{map[string]any{"from": from, "to": to}}})
		return err
	}
	if pair("192.0.2.1", "192.0.2.2") != nil || pair("2001:db8::1", "2001:db8::2") != nil {
		t.Error("a good pair was refused")
	}
	if pair("192.0.2.1", "192.0.2.1") == nil || pair("192.0.2.1", "2001:db8::2") == nil || pair("192.0.2.1", nil) == nil {
		t.Error("a bad pair was accepted")
	}
	if _, err := payloadPairs(map[string]any{}); err == nil {
		t.Error("no pair was accepted")
	}
	for _, p := range []map[string]any{{"action": "reboot"}, {"action": "layout", "username": "root;x", "ipAddress": "192.0.2.1"}, {"action": "layout", "username": "zztest", "ipAddress": "x"}} {
		if _, err := networkMove(p); err == nil {
			t.Errorf("%v accepted", p)
		}
	}
}

// The commands for NetworkManager and what it prints. nmcli itself is never run by a test: it talks
// to the live NetworkManager, also from a network namespace of its own.
func TestNetworkManagerText(t *testing.T) {
	if got := nmAddresses("192.0.2.10/24, 198.51.100.5/32\n2001:db8::1/64\n"); !slices.Equal(got, []string{"192.0.2.10/24", "198.51.100.5/32", "2001:db8::1/64"}) {
		t.Errorf("addresses: %v", got)
	}
	if got := nmAddresses("\n\n"); len(got) != 0 {
		t.Errorf("none: %v", got)
	}
	const uuid = "20ab7017-d12c-4e22-8e75-39860ea2c37d"
	if got := strings.Join(nmModifyArgs(uuid, "+", netip.MustParsePrefix("2001:db8::5/128")), " "); got != "connection modify uuid "+uuid+" +ipv6.addresses 2001:db8::5/128" {
		t.Error(got)
	}
	if got := strings.Join(nmModifyArgs(uuid, "-", netip.MustParsePrefix("192.0.2.5/32")), " "); got != "connection modify uuid "+uuid+" -ipv4.addresses 192.0.2.5/32" {
		t.Error(got)
	}
	if !nmUUIDRE.MatchString(uuid) || nmUUIDRE.MatchString("--") || ifaceRE.MatchString("eth0;x") || !ifaceRE.MatchString("eth0.5") {
		t.Error("uuid or interface check")
	}
}

func TestNetworkMoveFiles(t *testing.T) {
	dir := t.TempDir()
	hosts, env := filepath.Join(dir, "hosts"), filepath.Join(dir, "v3.env")
	const hostsText = "127.0.0.1 localhost\n192.0.2.10 other.example.com\n192.0.2.10 panel.example.com panel # otono-hostname\n"
	const envText = "OTONO_ADDR=0.0.0.0:2087\nOTONO_PUBLIC_URL=https://192.0.2.10:2087\nOTONO_DB_DSN=x192.0.2.10\n"
	for path, text := range map[string]string{hosts: hostsText, env: envText} {
		if err := os.WriteFile(path, []byte(text), 0640); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) string { raw, _ := os.ReadFile(path); return string(raw) }
	there, back := [][2]netip.Addr{{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("198.51.100.5")}}, [][2]netip.Addr{{netip.MustParseAddr("198.51.100.5"), netip.MustParseAddr("192.0.2.10")}}
	r, err := networkMoveFiles(hosts, env, there)
	if err != nil || len(r["changes"].([]map[string]any)) != 2 {
		t.Fatalf("%v %v", r, err)
	}
	// Only the panel's own line and the panel's own setting.
	if got := read(hosts); got != strings.Replace(hostsText, "192.0.2.10 panel", "198.51.100.5 panel", 1) {
		t.Errorf("hosts:\n%s", got)
	}
	if got := read(env); got != strings.Replace(envText, "https://192.0.2.10:", "https://198.51.100.5:", 1) {
		t.Errorf("env:\n%s", got)
	}
	if info, _ := os.Stat(env); info.Mode().Perm() != 0640 {
		t.Errorf("mode %v", info.Mode())
	}
	if r, err := networkMoveFiles(hosts, env, there); err != nil || len(r["changes"].([]map[string]any)) != 0 {
		t.Errorf("a second run changed something: %v %v", r, err)
	}
	if _, err := networkMoveFiles(hosts, env, back); err != nil || read(hosts) != hostsText || read(env) != envText {
		t.Errorf("back: %v\n%s%s", err, read(hosts), read(env))
	}
	_ = os.WriteFile(env, []byte("OTONO_PUBLIC_URL=https://[2001:db8::1]:2087\n"), 0640)
	if _, err := networkMoveFiles(hosts, env, [][2]netip.Addr{{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")}}); err != nil || read(env) != "OTONO_PUBLIC_URL=https://[2001:db8::2]:2087\n" {
		t.Errorf("IPv6: %v %s", err, read(env))
	}
	_ = os.WriteFile(env, []byte("OTONO_PUBLIC_URL=https://panel.example.com:2087\n"), 0640)
	if _, err := networkMoveFiles(hosts, env, there); err != nil || !strings.Contains(read(env), "panel.example.com") {
		t.Errorf("a name must stay: %v", err)
	}
}

func TestAddressMentions(t *testing.T) {
	file := filepath.Join(t.TempDir(), "sshd_config")
	text := "# ListenAddress 192.0.2.10\nListenAddress 192.0.2.10\nListenAddress 192.0.2.101\nListen 192.0.2.10:443\nListen [2001:DB8::1]:443\nversion 1.2.3\n"
	if err := os.WriteFile(file, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	got := addressMentions([]string{file, file + ".none"}, addrs("192.0.2.10", "2001:db8::1"))
	lines := []int{}
	for _, m := range got {
		lines = append(lines, m["line"].(int))
	}
	if !slices.Equal(lines, []int{2, 4, 5}) {
		t.Errorf("%v", got)
	}
	if len(addressMentions([]string{file}, nil)) != 0 {
		t.Error("no address asked for")
	}
}

// TestNetworkMoveNamespace takes an address off a dummy card and puts it back. It needs a network
// namespace of its own and refuses to run on the server's real network:
// OTONO_NETNS_TEST=1 unshare -n <test binary> -test.run '^TestNetworkMoveNamespace$'
func TestNetworkMoveNamespace(t *testing.T) {
	if os.Getenv("OTONO_NETNS_TEST") == "" {
		t.Skip("OTONO_NETNS_TEST not set")
	}
	own, err1 := os.Readlink("/proc/self/ns/net")
	first, err2 := os.Readlink("/proc/1/ns/net")
	if err1 != nil || err2 != nil || own == first {
		t.Fatal("this is the server's own network: run it with unshare -n")
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := runFor(10*time.Second, "ip", args...); err != nil {
			t.Fatalf("ip %v: %s", args, out)
		}
	}
	ip("link", "add", "zz0", "type", "dummy")
	ip("link", "set", "zz0", "up")
	ip("addr", "add", "192.0.2.10/24", "dev", "zz0")
	ip("route", "add", "default", "via", "192.0.2.1", "dev", "zz0")
	ip("addr", "add", "2001:db8:1::10/64", "dev", "zz0", "nodad")
	ip("-6", "route", "add", "default", "via", "2001:db8:1::1", "dev", "zz0")
	for _, a := range []string{"198.51.100.5", "203.0.113.5", "2001:db8::5", "2001:db8::6"} {
		if _, err := networkIP(map[string]any{"action": "add", "address": a, "interface": "zz0", "keepSource": true}); err != nil {
			t.Fatal(err)
		}
	}
	have := func() []string {
		t.Helper()
		list, _, _, _, err := networkNow()
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, c := range list {
			out = append(out, c.prefix.String())
		}
		slices.Sort(out)
		return out
	}
	before := have()
	if len(before) != 6 {
		t.Fatalf("addresses: %v", before)
	}
	list, routes, sources, dev, err := networkNow()
	if err != nil || !slices.Equal(sources, addrs("192.0.2.10", "2001:db8:1::10")) || dev[true] != "zz0" {
		t.Fatalf("sources %v dev %v: %v", sources, dev, err)
	}
	if p := removeProblem(list, routes, sources, addrs("192.0.2.10"), promotesSecondaries); !strings.Contains(p, "leave from") {
		t.Errorf("the source of the default route: %q", p)
	}
	if p := removeProblem(list, routes, sources, addrs("198.51.100.5", "2001:db8::5"), promotesSecondaries); p != "" {
		t.Fatal(p)
	}
	ipRemoveState = filepath.Join(t.TempDir(), "ip-remove.json")
	state := `{"until":"2030-01-01T00:00:00Z","items":[{"address":"198.51.100.5/32","interface":"zz0"},{"address":"2001:db8::5/128","interface":"zz0"}]}`
	if err := os.WriteFile(ipRemoveState, []byte(state), 0600); err != nil {
		t.Fatal(err)
	}
	pending, err := readIPRemove()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range pending.Items {
		ip("addr", "del", item.Address, "dev", item.Interface)
	}
	if got := have(); len(got) != 4 {
		t.Errorf("after the removal: %v", got)
	}
	// What the timer runs; a second run (a reboot brought them back already) changes nothing.
	for range 2 {
		if out, err := runFor(10*time.Second, "/bin/sh", "-c", ipRestoreScript(pending)); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	if _, _, after, _, err := networkNow(); err != nil || !slices.Equal(after, sources) {
		t.Errorf("connections leave from %v now, before from %v: %v", after, sources, err)
	}
	if got := have(); !slices.Equal(got, before) || fileExists(ipRemoveState) {
		t.Errorf("back: %v, before %v", got, before)
	}
}

// TestNetworkAttachNamespace adds and removes an address on a virtual card, with a stand-in nmcli
// that keeps the saved addresses in a file. Run it like TestNetworkMoveNamespace.
func TestNetworkAttachNamespace(t *testing.T) {
	if os.Getenv("OTONO_NETNS_TEST") == "" {
		t.Skip("OTONO_NETNS_TEST not set")
	}
	own, err1 := os.Readlink("/proc/self/ns/net")
	first, err2 := os.Readlink("/proc/1/ns/net")
	if err1 != nil || err2 != nil || own == first {
		t.Fatal("this is the server's own network: run it with unshare -n")
	}
	dir := t.TempDir()
	profile, broken := filepath.Join(dir, "saved"), filepath.Join(dir, "broken")
	const uuid = "2d2068e0-4025-4034-83a3-f216b9f6cae5"
	script := `#!/bin/sh
case "$*" in
*GENERAL.CON-UUID*) echo ` + uuid + ` ;;
*UUID,FILENAME*) echo ` + uuid + `:/etc/NetworkManager/system-connections/zz1.nmconnection ;;
*ipv4.addresses,ipv6.addresses*) cat ` + profile + ` ;;
*" +ipv"*) [ -e ` + broken + ` ] && { echo "Error: no"; exit 1; }; for a; do :; done; echo "$a" >> ` + profile + ` ;;
*" -ipv"*) for a; do :; done; grep -vxF "$a" ` + profile + ` > ` + profile + `.new; mv ` + profile + `.new ` + profile + ` ;;
esac
`
	for name, text := range map[string]string{"nmcli": script, "saved": "192.0.2.10/24\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	_, _ = runFor(10*time.Second, "ip", "link", "del", "zz0") // of the test above, in the same run
	for _, args := range []string{
		"link set lo up", "link add zz1 type veth peer name zz2", "link set zz1 up", "link set zz2 up",
		"addr add 192.0.2.10/24 dev zz1", "route add default via 192.0.2.1 dev zz1",
	} {
		if out, err := runFor(10*time.Second, "ip", strings.Fields(args)...); err != nil {
			t.Fatalf("ip %s: %s", args, out)
		}
	}
	state := func() (string, string) { // on the card, saved
		t.Helper()
		list, _, _, _, err := networkNow()
		if err != nil {
			t.Fatal(err)
		}
		live := []string{}
		for _, c := range list {
			live = append(live, c.prefix.String())
		}
		raw, err := os.ReadFile(profile)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(live, " "), strings.Join(strings.Fields(string(raw)), " ")
	}
	expect := func(step, wantLive, wantSaved string) {
		t.Helper()
		if live, saved := state(); live != wantLive || saved != wantSaved {
			t.Errorf("%s: on the card %q, saved %q; want %q and %q", step, live, saved, wantLive, wantSaved)
		}
	}
	call := func(action, address string, more ...string) (map[string]any, error) {
		p := map[string]any{"action": action, "addresses": []any{address}}
		for _, m := range more {
			if m == "force" {
				p["force"] = true
			} else {
				p["interface"] = m
			}
		}
		return networkMove(p)
	}
	const main = "192.0.2.10/24"
	if out, err := call("attach", "192.0.2.20"); err != nil || len(out["inUse"].([]string)) != 0 {
		t.Fatal(out, err)
	}
	expect("added", main+" 192.0.2.20/32", main+" 192.0.2.20/32")
	if _, err := call("attach", "192.0.2.20"); err != nil {
		t.Error("a second time:", err)
	}
	expect("added twice", main+" 192.0.2.20/32", main+" 192.0.2.20/32")
	if _, _, sources, _, err := networkNow(); err != nil || !slices.Equal(sources, addrs("192.0.2.10")) {
		t.Errorf("connections leave from %v: %v", sources, err)
	}

	// An address on the running card only, as from "ip addr add", is saved as it is.
	if out, err := runFor(10*time.Second, "ip", "addr", "add", "192.0.2.21/24", "dev", "zz1"); err != nil {
		t.Fatal(out)
	}
	if _, err := call("attach", "192.0.2.21"); err != nil {
		t.Error(err)
	}
	if _, saved := state(); !strings.HasSuffix(saved, "192.0.2.21/24") {
		t.Errorf("saved: %s", saved)
	}
	for _, a := range []string{"192.0.2.21", "192.0.2.20"} {
		if _, err := call("detach", a); err != nil {
			t.Error(err)
		}
	}
	expect("removed", main, main)

	// Refusals change nothing.
	if _, err := call("detach", "192.0.2.10"); err == nil || !strings.Contains(err.Error(), "leave from") {
		t.Error("the main address:", err)
	}
	if _, err := call("attach", "192.0.2.1", "force"); err == nil || !strings.Contains(err.Error(), "gateway") {
		t.Error("the gateway:", err)
	}
	pair := []any{map[string]any{"from": "192.0.2.10", "to": "192.0.2.1"}}
	if _, err := networkMove(map[string]any{"action": "add", "pairs": pair}); err == nil || !strings.Contains(err.Error(), "gateway") {
		t.Error("the gateway as the new address of a move:", err)
	}
	if _, err := call("attach", "192.0.2.22", "zz9"); err == nil {
		t.Error("a card that is not there was taken")
	}
	if err := os.WriteFile(broken, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := call("attach", "192.0.2.22"); err == nil {
		t.Error("an address was added without being saved")
	}
	expect("refused", main, main)
	_ = os.Remove(broken)

	// A check that does not run is not "free".
	fake := filepath.Join(dir, "arping")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nexit 2\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if out, err := call("attach", "192.0.2.22"); err != nil || !slices.Equal(out["unchecked"].([]string), []string{"192.0.2.22"}) {
		t.Errorf("a failed check: %v %v", out, err)
	}
	expect("not checked", main, main)
	_ = os.Remove(fake)

	// Another machine has it: here the other end of the cable, in a network of its own.
	if _, err := runFor(5*time.Second, "sh", "-c", "command -v arping"); err != nil {
		t.Skip("no arping here")
	}
	neighbour := exec.Command("unshare", "-n", "sleep", "60")
	if err := neighbour.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = neighbour.Process.Kill(); _ = neighbour.Wait() }()
	time.Sleep(300 * time.Millisecond)
	pid := strconv.Itoa(neighbour.Process.Pid)
	if out, err := runFor(10*time.Second, "sh", "-c", "ip link set zz2 netns "+pid+" && nsenter -t "+pid+" -n sh -c 'ip link set zz2 up; ip addr add 192.0.2.30/24 dev zz2' && sleep 1"); err != nil {
		t.Fatal(out)
	}
	if out, err := call("attach", "192.0.2.30"); err != nil || !slices.Equal(out["inUse"].([]string), []string{"192.0.2.30"}) {
		t.Errorf("an address of another machine: %v %v", out, err)
	}
	expect("in use elsewhere", main, main)
	if _, err := call("attach", "192.0.2.30", "force"); err != nil {
		t.Error(err)
	}
	expect("forced", main+" 192.0.2.30/32", main+" 192.0.2.30/32")
}

func TestIPRemoveState(t *testing.T) {
	ipRemoveState = filepath.Join(t.TempDir(), "ip-remove.json")
	for _, bad := range []string{"", "{", `{"items":[{"address":"1.2.3.4/32; reboot","interface":"eth0"}]}`, `{"items":[{"address":"1.2.3.4/32","interface":"eth0;reboot"}]}`} {
		_ = os.WriteFile(ipRemoveState, []byte(bad), 0600)
		if _, err := readIPRemove(); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

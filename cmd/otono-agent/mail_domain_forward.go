package main

// Forwarding a whole domain: mail for anything@a goes to the same name on b, when b has that
// address. The forwards live in the catch-all file (site_tools.go) as "#fwd a b" comment lines,
// next to the lines made from them, so one rewrite keeps the two in step.
//
// Every address of b gets its own line ("x@a x@b"). A single "@a @b" line would make Postfix
// accept any name on a and find out later that b does not have it: the bounce would then go to
// whoever the sender claims to be. An unknown name is refused during the SMTP conversation
// instead. "@a @b" is written only when b has a catch-all, because then b refuses nobody.

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

const domainForwardMark = "#fwd"

// catchallState is what the catch-all file is made from.
type catchallState struct {
	targets  map[string]string // domain to catch-all address, parked ones included
	forwards map[string]string // domain to the domain that receives its mail
}

func parseCatchall(text string) catchallState {
	st := catchallState{map[string]string{}, map[string]string{}}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == domainForwardMark {
			st.forwards[f[1]] = f[2]
			continue
		}
		if len(f) != 2 {
			continue
		}
		// "#@domain dest" is a catch-all parked while the domain's mail is routed elsewhere.
		// "@a @b" comes from a domain forward, not from the owner's catch-all.
		if domain, ok := strings.CutPrefix(strings.TrimPrefix(f[0], "#"), "@"); ok && !strings.HasPrefix(f[1], "@") {
			st.targets[domain] = f[1]
		}
	}
	return st
}

// mapKeys returns the first field of each line of a Postfix map, by domain.
func mapKeys(text string) map[string][]string {
	out := map[string][]string{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if at := strings.LastIndex(f[0], "@"); at > 0 {
			key := strings.ToLower(f[0])
			out[key[at+1:]] = append(out[key[at+1:]], key)
		}
	}
	return out
}

// catchallText renders the file. boxes is otono-mailboxes, aliases otono-aliases; local says
// whether this server receives a domain's mail. circles names the domains whose forward would
// send some mail round in a circle: those addresses get no line and are refused.
func catchallText(st catchallState, boxes, aliases string, local func(string) bool) (text string, circles []string) {
	boxKeys, aliasKeys := mapKeys(boxes), mapKeys(aliases)
	own := map[string]map[string]bool{}
	for _, keys := range []map[string][]string{boxKeys, aliasKeys} {
		for domain, list := range keys {
			if own[domain] == nil {
				own[domain] = map[string]bool{}
			}
			for _, address := range list {
				own[domain][address[:strings.LastIndex(address, "@")]] = true
			}
		}
	}
	next := map[string]string{}
	for a, b := range st.forwards {
		if local(a) && local(b) {
			next[a] = b
		}
	}
	// names: the local parts domain receives, its own and those of the domains behind it.
	names := func(domain string) map[string]bool {
		out, seen := map[string]bool{}, map[string]bool{}
		for d := domain; d != "" && !seen[d]; d = next[d] {
			seen[d] = true
			for name := range own[d] {
				out[name] = true
			}
		}
		return out
	}
	// wild: domain takes every name, itself or through the domains behind it.
	wild := func(domain string) bool {
		seen := map[string]bool{}
		for d := domain; d != "" && !seen[d]; d = next[d] {
			seen[d] = true
			if st.targets[d] != "" && local(d) {
				return true
			}
		}
		return false
	}

	exact, all := map[string]string{}, map[string]string{} // the generated lines
	for domain, dest := range st.targets {
		if local(domain) {
			all[domain] = dest
		}
	}
	for a, b := range next {
		for name := range names(b) {
			if !own[a][name] {
				exact[name+"@"+a] = name + "@" + b
			}
		}
		if all[a] == "" && wild(b) {
			all[a] = "@" + b
		}
	}
	aliasTo := map[string]string{}
	for _, line := range strings.Split(aliases, "\n") {
		if f := strings.Fields(line); len(f) >= 2 {
			aliasTo[strings.ToLower(f[0])] = strings.ToLower(f[1])
		}
	}
	boxSet := map[string]bool{}
	for _, list := range boxKeys {
		for _, address := range list {
			boxSet[address] = true
		}
	}
	// circle follows an address the way Postfix does and reports whether it comes back.
	circle := func(address string) bool {
		seen := map[string]bool{}
		for {
			if seen[address] {
				return true
			}
			seen[address] = true
			to := aliasTo[address]
			if to == "" && boxSet[address] {
				return false
			}
			if to == "" {
				to = exact[address]
			}
			if to == "" {
				at := strings.LastIndex(address, "@")
				if at < 0 {
					return false
				}
				if to = all[address[at+1:]]; strings.HasPrefix(to, "@") {
					to = address[:at] + to
				}
			}
			// shortcut: a forwarder with several destinations ends the search, so a circle behind one of
			// them is found by Postfix only; follow each of them when domain forwards meet such forwarders.
			if to == "" || to == address || strings.Contains(to, ",") {
				return false
			}
			address = to
		}
	}
	bad := map[string]bool{}
	drop := []string{}
	for address := range exact {
		if circle(address) {
			drop = append(drop, address)
		}
	}
	for _, address := range drop {
		delete(exact, address)
		bad[address[strings.LastIndex(address, "@")+1:]] = true
	}
	for a, dest := range all {
		if strings.HasPrefix(dest, "@") && circle("otono-no-such-name@"+a) {
			delete(all, a)
			bad[a] = true
		}
	}

	lines := []string{}
	for address, to := range exact {
		lines = append(lines, address+" "+to)
	}
	for domain, dest := range all {
		lines = append(lines, "@"+domain+" "+dest)
		// Postfix would otherwise give the mail of every real mailbox to the "@domain" line.
		for _, address := range boxKeys[domain] {
			lines = append(lines, address+" "+address)
		}
	}
	for domain, dest := range st.targets {
		// A remote or backup domain's mail must reach its MX unchanged, not the catch-all.
		if !local(domain) {
			lines = append(lines, "#@"+domain+" "+dest)
		}
	}
	for a, b := range st.forwards {
		lines = append(lines, domainForwardMark+" "+a+" "+b)
	}
	sort.Strings(lines)
	for a := range bad {
		circles = append(circles, a)
	}
	sort.Strings(circles)
	return strings.Join(lines, "\n") + "\n", circles
}

// domainForwardChain refuses a forward that leads back to the domain it starts from.
func domainForwardChain(forwards map[string]string, from, to string) error {
	path, seen := from, map[string]bool{}
	for d := to; d != "" && !seen[d]; d = forwards[d] {
		seen[d] = true
		path += " > " + d
		if d == from {
			return errors.New("this would send the mail round in a circle: " + path)
		}
	}
	return nil
}

// mailDomainForward is the mail.domainforward op. {get:true} lists the forwards;
// {domain, target} sets one, an empty target removes it. {split: domains} comes from the worker:
// these domains moved to another account, so forwards between them and other domains end.
func mailDomainForward(payload map[string]any) (map[string]any, error) {
	if boolValue(payload, "get") {
		text, err := readMailMap(catchallPath)
		if err != nil {
			return nil, err
		}
		return map[string]any{"forwards": parseCatchall(text).forwards}, nil
	}
	if list, ok := payload["split"].([]any); ok {
		moved := map[string]bool{}
		for _, d := range list {
			name, _ := d.(string)
			moved[strings.ToLower(name)] = true
		}
		var dropped []string
		if err := updateCatchall(func(st catchallState) error {
			dropped = splitDomainForwards(st.forwards, moved)
			return nil
		}); err != nil || len(dropped) == 0 {
			return nil, err
		}
		return map[string]any{"dropped": dropped}, mailReload()
	}
	domain, target := strings.ToLower(str(payload, "domain")), strings.ToLower(str(payload, "target"))
	if !domainRE.MatchString(domain) || (target != "" && !domainRE.MatchString(target)) {
		return nil, errors.New("invalid mail domain")
	}
	if target != "" {
		for _, d := range []string{domain, target} {
			if !hostedLocally(d) || mailRoutingMode(d) != "local" {
				return nil, fmt.Errorf("this server does not receive the mail of %s", d)
			}
		}
	}
	if err := updateCatchall(func(st catchallState) error {
		if target == "" {
			delete(st.forwards, domain)
			return nil
		}
		if err := domainForwardChain(st.forwards, domain, target); err != nil {
			return err
		}
		st.forwards[domain] = target
		return nil
	}); err != nil {
		return nil, err
	}
	if err := mailReload(); err != nil {
		return nil, err
	}
	return map[string]any{"domain": domain, "target": target}, nil
}

// splitDomainForwards removes the forwards with exactly one side in moved and names them.
func splitDomainForwards(forwards map[string]string, moved map[string]bool) []string {
	dropped := []string{}
	for a, b := range forwards {
		if moved[a] != moved[b] {
			delete(forwards, a)
			dropped = append(dropped, a+" > "+b)
		}
	}
	sort.Strings(dropped)
	return dropped
}

// forgetDomainForwards drops the forwards from and to a domain whose mail is removed.
func forgetDomainForwards(domain string) error {
	return updateCatchall(func(st catchallState) error {
		for a, b := range st.forwards {
			if a == domain || b == domain {
				delete(st.forwards, a)
			}
		}
		return nil
	})
}

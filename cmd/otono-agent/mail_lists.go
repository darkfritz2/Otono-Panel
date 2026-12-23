package main

// Mailing lists. A list address is accepted by Postfix through the virtual mailbox map;
// the content filter (mailFilter) sees mail for it before delivery and sends one copy to
// every member through sendmail, so local forwarders among the members expand as usual.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	mailListMaxMembers = 2000
	mailListMaxSize    = 5 << 20 // one post becomes up to 2000 copies
	mailListPostsHour  = 30
)

// listPosts limits posts per list and hour (in memory: a restart resets it).
var listPosts = struct {
	sync.Mutex
	at map[string][]time.Time
}{at: map[string][]time.Time{}}

var mailListDir = "/etc/otono/mail/lists" // a variable for the tests

// listBounceAddress is the envelope sender of list copies: bounces and auto-replies go
// there (and on to the owner) instead of back to the list.
func listBounceAddress(address string) string {
	local, domain, _ := strings.Cut(address, "@")
	return local + "-bounces@" + domain
}

// listForBounce returns the list whose bounce address is recipient.
func listForBounce(recipient string) *mailList {
	local, domain, _ := strings.Cut(recipient, "@")
	base, found := strings.CutSuffix(local, "-bounces")
	if !found || base == "" {
		return nil
	}
	return loadMailList(base + "@" + domain)
}

// mailList is a list's settings file (mailListDir/<address>.json).
type mailList struct {
	Address string   `json:"address"`
	Owner   string   `json:"owner"`
	Members []string `json:"members"`
	Policy  string   `json:"policy"`  // members, anyone, owner
	ReplyTo string   `json:"replyTo"` // list, sender
	Prefix  string   `json:"prefix"`
}

// mailListPath: the callers validate address first (validMailAddress), as it becomes a file name.
func mailListPath(address string) string { return filepath.Join(mailListDir, address+".json") }

// loadMailList returns the list at address, or nil when there is none.
func loadMailList(address string) *mailList {
	if !validMailAddress(address) {
		return nil
	}
	raw, err := os.ReadFile(mailListPath(strings.ToLower(address)))
	if err != nil {
		return nil
	}
	var list mailList
	if json.Unmarshal(raw, &list) != nil || list.Address == "" {
		return nil
	}
	return &list
}

// mailListOp creates, updates or (remove) deletes a list.
func mailListOp(payload map[string]any) (map[string]any, error) {
	address := strings.ToLower(str(payload, "address"))
	if !validMailAddress(address) {
		return nil, errors.New("invalid list address")
	}
	domain := address[strings.LastIndex(address, "@")+1:]
	if boolValue(payload, "remove") {
		if err := os.Remove(mailListPath(address)); err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		if err := removeMailKey("/etc/postfix/otono-mailboxes", address); err != nil {
			return nil, err
		}
		if err := removeMailKey("/etc/postfix/otono-mailboxes", listBounceAddress(address)); err != nil {
			return nil, err
		}
		refreshCatchall()
		return map[string]any{"address": address, "removed": true}, mailReload()
	}
	list := mailList{Address: address, Owner: strings.ToLower(str(payload, "owner")), Policy: str(payload, "policy"), ReplyTo: str(payload, "replyTo"), Prefix: str(payload, "prefix")}
	if !validMailAddress(list.Owner) {
		return nil, errors.New("invalid owner address")
	}
	if list.Policy != "members" && list.Policy != "anyone" && list.Policy != "owner" {
		return nil, errors.New("policy must be members, anyone or owner")
	}
	if list.ReplyTo != "list" && list.ReplyTo != "sender" {
		return nil, errors.New("replyTo must be list or sender")
	}
	if len(list.Prefix) > 40 || strings.ContainsAny(list.Prefix, "\r\n") {
		return nil, errors.New("invalid subject prefix")
	}
	seen := map[string]bool{}
	for _, raw := range anySlice(payload["members"]) {
		member := strings.ToLower(strings.TrimSpace(fmt.Sprint(raw)))
		if !validMailAddress(member) {
			return nil, fmt.Errorf("invalid member %q", member)
		}
		if member == address || seen[member] {
			continue
		}
		seen[member] = true
		list.Members = append(list.Members, member)
	}
	if len(list.Members) > mailListMaxMembers {
		return nil, fmt.Errorf("at most %d members", mailListMaxMembers)
	}
	if err := mailConfigure(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(mailListDir, 0750); err != nil {
		return nil, err
	}
	raw, _ := json.MarshalIndent(list, "", "  ")
	temp := mailListPath(address) + ".tmp"
	if err := os.WriteFile(temp, raw, 0640); err != nil {
		return nil, err
	}
	if err := renameSynced(temp, mailListPath(address)); err != nil {
		return nil, err
	}
	// The value is never used for delivery: the content filter takes the mail first.
	if err := appendMailLine("/etc/postfix/otono-mailboxes", address+" "+domain+"/.otono-list/"); err != nil {
		return nil, err
	}
	if err := appendMailLine("/etc/postfix/otono-mailboxes", listBounceAddress(address)+" "+domain+"/.otono-list/"); err != nil {
		return nil, err
	}
	refreshCatchall()
	if err := mailReload(); err != nil {
		return nil, err
	}
	return map[string]any{"address": address, "members": len(list.Members)}, nil
}

// removeDomainLists deletes the lists of a mail domain being removed.
func removeDomainLists(domain string) {
	paths, _ := filepath.Glob(filepath.Join(mailListDir, "*@"+domain+".json"))
	for _, path := range paths {
		_ = os.Remove(path)
	}
}

// headerField is one header with its continuation lines.
type headerField struct{ name, raw string }

// splitMessage separates the header fields (names in lower case, raw text kept) from the body.
func splitMessage(message string) ([]headerField, string) {
	message = strings.ReplaceAll(message, "\r\n", "\n")
	head, body, found := strings.Cut(message, "\n\n")
	if !found {
		head, body = message, ""
	}
	fields := []headerField{}
	for _, line := range strings.Split(head, "\n") {
		if (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")) && len(fields) > 0 {
			fields[len(fields)-1].raw += "\n" + line
			continue
		}
		name, _, _ := strings.Cut(line, ":")
		fields = append(fields, headerField{strings.ToLower(strings.TrimSpace(name)), line})
	}
	return fields, body
}

// handleListMessage distributes a message sent to a list.
// The posting check uses the envelope sender, which a sender can forge: it keeps a list
// tidy, it is not a security boundary.
func handleListMessage(list *mailList, sender, message string) (map[string]any, error) {
	fields, body := splitMessage(message)
	for _, field := range fields {
		// The list already handled this message: a list among its own members, or a loop.
		_, value, _ := strings.Cut(field.raw, ":")
		if field.name == "x-otono-list" && strings.EqualFold(strings.TrimSpace(value), list.Address) {
			return map[string]any{"action": "dropped-loop"}, nil
		}
	}
	if sender == "" {
		// A bounce for a list copy: the owner deals with it.
		if err := reinject("", list.Owner, message); err != nil {
			return nil, err
		}
		return map[string]any{"action": "bounce-to-owner"}, nil
	}
	sender = strings.ToLower(sender)
	allowed := list.Policy == "anyone" || sender == list.Owner
	if list.Policy == "members" {
		for _, member := range list.Members {
			if member == sender {
				allowed = true
			}
		}
	}
	if !allowed {
		// Dropped quietly: a reject would send backscatter to forged senders.
		log.Printf("mailing list %s: post from %s refused by policy %s", list.Address, sender, list.Policy)
		return map[string]any{"action": "refused"}, nil
	}
	if len(list.Members) == 0 {
		return map[string]any{"action": "no-members"}, nil
	}
	// Errors below bounce the post to its sender.
	if len(message) > mailListMaxSize {
		return nil, fmt.Errorf("the message is larger than %d MB, the limit of mailing lists", mailListMaxSize>>20)
	}
	listPosts.Lock()
	recent := []time.Time{}
	for _, at := range listPosts.at[list.Address] {
		if time.Since(at) < time.Hour {
			recent = append(recent, at)
		}
	}
	if len(recent) >= mailListPostsHour {
		listPosts.Unlock()
		return nil, fmt.Errorf("%s accepts at most %d posts per hour", list.Address, mailListPostsHour)
	}
	listPosts.at[list.Address] = append(recent, time.Now())
	listPosts.Unlock()
	local, domain, _ := strings.Cut(list.Address, "@")
	drop := map[string]bool{"list-id": true, "list-post": true, "precedence": true, "return-path": true}
	if list.ReplyTo == "list" {
		drop["reply-to"] = true
	}
	out := []string{"X-Otono-List: " + list.Address, "List-Id: <" + local + "." + domain + ">", "List-Post: <mailto:" + list.Address + ">", "Precedence: list"}
	if list.ReplyTo == "list" {
		out = append(out, "Reply-To: "+list.Address)
	}
	for _, field := range fields {
		if drop[field.name] {
			continue
		}
		if field.name == "subject" && list.Prefix != "" && !strings.Contains(field.raw, list.Prefix) {
			_, value, _ := strings.Cut(field.raw, ":")
			field.raw = "Subject: " + list.Prefix + " " + strings.TrimLeft(value, " ")
		}
		out = append(out, field.raw)
	}
	text := strings.Join(out, "\n") + "\n\n" + body
	// One sendmail call (one queue file, all or nothing) through cleanup, so member
	// forwarders and aliases expand. 45 s: under the filter shim's 60 s deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/sendmail", append([]string{"-i", "-f", listBounceAddress(list.Address), "--"}, list.Members...)...)
	cmd.Stdin = strings.NewReader(text)
	cmd.WaitDelay = 5 * time.Second
	if output, err := cmd.CombinedOutput(); err != nil {
		if ctx.Err() != nil {
			return nil, errors.New("sendmail timed out")
		}
		return nil, fmt.Errorf("sendmail: %s", strings.TrimSpace(string(output)))
	}
	return map[string]any{"action": "distributed", "members": len(list.Members)}, nil
}

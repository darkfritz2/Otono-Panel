package main

// The Postfix queue (mail.queue: list, view, flush, and deliver, delete, hold, release or requeue
// for one message, the selected ones or every message a filter selects); the mail log search
// (mail.tracking) is in mail_tracking.go. The queue is read with postqueue -j and postcat, and
// changed with postsuper and postqueue.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// postfixTested is the newest Postfix this page was tested with.
const postfixTested = "3.8"

func postfixVersion() string {
	out, _ := outFor(10*time.Second, "postconf", "-h", "mail_version")
	return strings.TrimSpace(string(out))
}

// Queue IDs: short (hex) or long (base 52 plus digits, enable_long_queue_ids).
var queueIDRE = regexp.MustCompile(`^[0-9A-Za-z]{5,40}$`)

// queueMessage is one line of postqueue -j.
type queueMessage struct {
	Queue      string `json:"queue_name"`
	ID         string `json:"queue_id"`
	Arrival    int64  `json:"arrival_time"`
	Size       int64  `json:"message_size"`
	Sender     string `json:"sender"`
	Recipients []struct {
		Address string `json:"address"`
		Reason  string `json:"delay_reason"`
	} `json:"recipients"`
}

// queueFilter selects queued messages; empty fields match everything.
type queueFilter struct {
	Queue       string // active, deferred, hold, incoming, maildrop
	Sender      string // substring, any case
	Recipient   string
	OlderHours  int
	OlderMins   int  // added to OlderHours
	BouncesOnly bool // null sender (MAILER-DAEMON)
	// incoming: a recipient has its mailbox here; outgoing: a recipient has not.
	Direction string
	// One text test: Field (id, from, to, subject) Op (contain, begin, end, equal) Text.
	Field, Op, Text string
	Not             bool
	// One account's mail (the API fills it in); nil is any sender.
	Account *queueAccount
}

// queueAccount: senders at the account's domains or exactly one of its addresses. Matches
// nothing when the account has neither.
type queueAccount struct {
	Domains map[string]bool
	Senders map[string]bool
}

func (f queueFilter) empty() bool {
	return f.Queue == "" && f.Sender == "" && f.Recipient == "" && f.OlderHours == 0 && f.OlderMins == 0 && !f.BouncesOnly && f.Account == nil && f.Direction == "" && f.Text == ""
}

// textIs applies the filter's text test to the values of its field: one match is enough, and Not
// turns the answer round.
func (f queueFilter) textIs(values ...string) bool {
	hit := false
	for _, v := range values {
		v = strings.ToLower(v)
		switch f.Op {
		case "begin":
			hit = hit || strings.HasPrefix(v, f.Text)
		case "end":
			hit = hit || strings.HasSuffix(v, f.Text)
		case "equal":
			hit = hit || v == f.Text
		default:
			hit = hit || strings.Contains(v, f.Text)
		}
	}
	return hit != f.Not
}

// match tests everything postqueue tells; the subject is not in there (see eachMatching).
func (f queueFilter) match(m queueMessage) bool {
	if f.Queue != "" && m.Queue != f.Queue {
		return false
	}
	if f.Account != nil {
		s := strings.ToLower(m.Sender)
		at := strings.LastIndex(s, "@")
		if at < 0 || !f.Account.Senders[s] && !f.Account.Domains[s[at+1:]] {
			return false
		}
	}
	if f.BouncesOnly && m.Sender != "" {
		return false
	}
	if f.Sender != "" && !strings.Contains(strings.ToLower(m.Sender), f.Sender) {
		return false
	}
	if age := time.Duration(f.OlderHours)*time.Hour + time.Duration(f.OlderMins)*time.Minute; age > 0 && time.Since(time.Unix(m.Arrival, 0)) < age {
		return false
	}
	to := make([]string, len(m.Recipients))
	for i, r := range m.Recipients {
		to[i] = r.Address
	}
	if f.Direction != "" && !slices.ContainsFunc(to, func(a string) bool {
		return hostedLocally(strings.ToLower(a[strings.LastIndex(a, "@")+1:])) == (f.Direction == "incoming")
	}) {
		return false
	}
	if f.Text != "" {
		switch {
		case f.Field == "id" && !f.textIs(m.ID), f.Field == "from" && !f.textIs(m.Sender), f.Field == "to" && !f.textIs(to...):
			return false
		}
	}
	if f.Recipient != "" {
		for _, r := range m.Recipients {
			if strings.Contains(strings.ToLower(r.Address), f.Recipient) {
				return true
			}
		}
		return false
	}
	return true
}

// eachQueued streams postqueue -j (one JSON object per message), for at most 2 minutes.
func eachQueued(fn func(queueMessage)) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "postqueue", "-j")
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	r := bufio.NewReaderSize(out, 64<<10)
	for {
		line, err := r.ReadBytes('\n')
		var m queueMessage
		if len(line) > 0 && json.Unmarshal(line, &m) == nil && queueIDRE.MatchString(m.ID) {
			if strings.EqualFold(m.Sender, "MAILER-DAEMON") {
				m.Sender = ""
			} // postqueue's name for the null sender
			fn(m)
		}
		if err != nil {
			break
		}
	}
	if err := cmd.Wait(); err != nil {
		if ctx.Err() != nil {
			return errors.New("postqueue took over 2 minutes")
		}
		return err
	}
	return nil
}

// A test of the subject opens every message, so it is limited.
const (
	queueSubjectMax  = 2000
	queueSubjectTime = time.Minute
	queueDeliverMax  = 1000
	queueShown       = 500
)

// eachMatching calls fn for every message the filter selects, and seen (if any) for every message
// in the queue. It fails, instead of leaving messages out, when the subject test is too much work.
func eachMatching(f queueFilter, seen, fn func(queueMessage)) error {
	bySubject := f.Text != "" && f.Field == "subject"
	open, n := []queueMessage{}, 0
	err := eachQueued(func(m queueMessage) {
		if seen != nil {
			seen(m)
		}
		if !f.match(m) {
			return
		}
		if !bySubject {
			fn(m)
			return
		}
		if n++; n <= queueSubjectMax {
			open = append(open, m)
		}
	})
	if err != nil {
		return err
	}
	if n > queueSubjectMax {
		return fmt.Errorf("a search by subject opens every message, and %d are too many (at most %d): narrow it with a queue, sender or age", n, queueSubjectMax)
	}
	until := time.Now().Add(queueSubjectTime)
	for _, m := range open {
		if time.Now().After(until) {
			return errors.New("the search by subject took over a minute: narrow it with a queue, sender or age")
		}
		if subject, err := queueSubject(m.ID); err == nil && f.textIs(subject) { // an error: it left the queue
			fn(m)
		}
	}
	return nil
}

// queueSubject reads a queued message's whole subject: a test of a shortened one could select, and
// delete, the wrong message.
func queueSubject(id string) (string, error) {
	raw, err := outFor(10*time.Second, "postcat", "-hq", id)
	if err != nil {
		return "", err
	}
	headers, _ := scanHeaders(string(raw))
	return decodeWords(headers["subject"]), nil
}

// queueApply runs postsuper flag (-d delete, -h hold, -H release, -r requeue) on every message
// the filter selects.
func queueApply(flag string, f queueFilter) (int, error) {
	byQueue := map[string][]string{}
	if err := eachMatching(f, nil, func(m queueMessage) { byQueue[m.Queue] = append(byQueue[m.Queue], m.ID) }); err != nil {
		return 0, err
	}
	return queueSuper(flag, byQueue)
}

// queueSelected finds the messages picked on the page. The arrival time must match too: Postfix
// may give a short queue ID to a new message once the old one is gone.
func queueSelected(payload map[string]any) (map[string][]string, error) {
	list, _ := payload["selected"].([]any)
	if len(list) == 0 || len(list) > queueShown {
		return nil, fmt.Errorf("select 1 to %d messages", queueShown)
	}
	want := map[string]string{}
	for _, item := range list {
		m, _ := item.(map[string]any)
		id := str(m, "id")
		if !queueIDRE.MatchString(id) {
			return nil, errors.New("invalid queue id")
		}
		want[id] = str(m, "arrival")
	}
	byQueue := map[string][]string{}
	err := eachQueued(func(m queueMessage) {
		if at, ok := want[m.ID]; ok && at == queueTime(m) {
			byQueue[m.Queue] = append(byQueue[m.Queue], m.ID)
		}
	})
	return byQueue, err
}

func queueTime(m queueMessage) string { return time.Unix(m.Arrival, 0).UTC().Format(time.RFC3339) }

// queueDeliver asks Postfix to try the deferred ones among these messages now.
func queueDeliver(ids []string) (int, error) {
	if len(ids) > queueDeliverMax {
		return 0, fmt.Errorf("%d messages are too many to deliver one by one (at most %d): use Deliver all now", len(ids), queueDeliverMax)
	}
	for i, id := range ids {
		if out, err := runFor(time.Minute, "postqueue", "-i", id); err != nil {
			return i, errors.New(lastLines(out, 2))
		}
	}
	return len(ids), nil
}

// queueSuper runs postsuper on messages, one queue at a time: a short queue ID may be reused by
// new mail in another queue between listing and acting.
func queueSuper(flag string, byQueue map[string][]string) (int, error) {
	n := 0
	defer func() { // count again: also after a failure, when some are done
		queueCounted.Lock()
		queueCounted.at = time.Time{}
		queueCounted.Unlock()
	}()
	for queue, ids := range byQueue {
		cmd := exec.Command("postsuper", flag, "-", queue)
		cmd.Stdin = strings.NewReader(strings.Join(ids, "\n") + "\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			return n, errors.New(lastLines(string(out), 2))
		}
		n += len(ids)
	}
	return n, nil
}

// queueCountCached: the number of queued messages, counted at most every 5 minutes.
var queueCounted struct {
	sync.Mutex
	at  time.Time
	n   int
	err error
}

func queueCountCached() (int, error) {
	queueCounted.Lock()
	defer queueCounted.Unlock()
	if time.Since(queueCounted.at) > 5*time.Minute {
		n := 0
		queueCounted.err = eachQueued(func(queueMessage) { n++ })
		queueCounted.n, queueCounted.at = n, time.Now()
	}
	return queueCounted.n, queueCounted.err
}

// queueDone answers a change of many messages; an error says how many were done before it.
func queueDone(op string, n int, err error) (map[string]any, error) {
	if err != nil && n > 0 {
		return nil, fmt.Errorf("%s: %d email(s) were done, then: %w", op, n, err)
	}
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "op": op, "count": n}, nil
}

var queueFlags = map[string]string{"delete": "-d", "hold": "-h", "release": "-H", "requeue": "-r"}

// queueView shows one queued message: envelope, headers, text and what the mail log says of it.
func queueView(id string) (map[string]any, error) {
	var found *queueMessage
	if err := eachQueued(func(m queueMessage) {
		if m.ID == id {
			found = &m
		}
	}); err != nil {
		return nil, err
	}
	gone := errors.New("this message is no longer in the queue")
	if found == nil {
		return nil, gone
	}
	raw, err := outFor(30*time.Second, "postcat", "-hbq", id) // at most 1 MB
	if err != nil {
		return nil, gone
	}
	envelope, _ := outFor(30*time.Second, "postcat", "-eq", id)
	lines := []string{}
	if log, err := tailFile(mailLogPath, 32<<20); err == nil {
		for _, line := range strings.Split(string(log), "\n") {
			if strings.Contains(line, " "+id+": ") {
				lines = append(lines, truncate(strings.ToValidUTF8(line, "?"), 1000))
			}
		}
	}
	if len(lines) > 200 {
		lines = lines[len(lines)-200:]
	}
	view := messageView(string(raw))
	delete(view, "html")
	return map[string]any{"message": queueEntry(*found), "view": view, "cut": len(raw) == 1<<20,
		"envelope": truncate(strings.ToValidUTF8(string(envelope), "?"), 16<<10), "log": lines}, nil
}

// queueEntry is a message as the page gets it.
func queueEntry(m queueMessage) map[string]any {
	rcpts, reason := []string{}, ""
	for _, r := range m.Recipients {
		rcpts = append(rcpts, r.Address)
		if reason == "" {
			reason = r.Reason
		}
	}
	sender := m.Sender
	if sender == "" {
		sender = "<>"
	}
	return map[string]any{"id": m.ID, "queue": m.Queue, "size": m.Size, "sender": sender, "recipients": rcpts,
		"reason": truncate(reason, 300), "arrival": queueTime(m)}
}

// mailQueue is the mail.queue op. One message by id (view, deliver, delete, requeue, hold,
// release), the whole queue (flush), the messages picked on the page (selected), every message a
// filter selects (bulk), or the list with totals.
func mailQueue(payload map[string]any) (map[string]any, error) {
	action := strings.ToLower(str(payload, "action"))
	id := strings.TrimSpace(str(payload, "id"))
	if id != "" && !queueIDRE.MatchString(id) {
		return nil, errors.New("invalid queue id")
	}
	switch action {
	case "view", "deliver":
		if id == "" {
			return nil, errors.New("queue id required")
		}
		if action == "view" {
			return queueView(id)
		}
		if _, err := queueDeliver([]string{id}); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "id": id}, nil
	case "delete", "requeue", "hold", "release":
		if id == "" {
			return nil, errors.New("queue id required")
		}
		if (action == "hold" || action == "release") && msScored() {
			return nil, errMSHold
		}
		// queueIDRE needs five characters, so id is never postsuper's keyword ALL.
		cmd := exec.Command("postsuper", queueFlags[action], id)
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, errors.New(lastLines(string(out), 2))
		}
		return map[string]any{"ok": true, "id": id}, nil
	case "flush":
		if out, err := exec.Command("postqueue", "-f").CombinedOutput(); err != nil {
			return nil, errors.New(lastLines(string(out), 2))
		}
		return map[string]any{"ok": true}, nil
	case "bulk", "selected":
		// Every message the filter selects, or those picked on the page.
		op := str(payload, "op")
		flag, ok := queueFlags[op]
		if !ok && op != "deliver" {
			return nil, errors.New("op must be deliver, delete, hold, release or requeue")
		}
		if (op == "hold" || op == "release") && msScored() {
			return nil, errMSHold
		}
		if action == "selected" {
			byQueue, err := queueSelected(payload)
			if err != nil {
				return nil, err
			}
			n := 0
			if op == "deliver" {
				n, err = queueDeliver(byQueue["deferred"])
			} else {
				n, err = queueSuper(flag, byQueue)
			}
			return queueDone(op, n, err)
		}
		f, err := queueFilterFrom(payload)
		if err != nil {
			return nil, err
		}
		if f.empty() && op == "delete" && payload["all"] != true {
			return nil, errors.New("deleting the whole queue needs all: true")
		}
		n := 0
		if op == "deliver" {
			ids := []string{}
			err = eachMatching(f, nil, func(m queueMessage) {
				if m.Queue == "deferred" {
					ids = append(ids, m.ID)
				}
			})
			if err == nil {
				n, err = queueDeliver(ids)
			}
		} else {
			n, err = queueApply(flag, f)
		}
		return queueDone(op, n, err)
	case "", "list":
	default:
		return nil, errors.New("unknown queue action")
	}
	f, err := queueFilterFrom(payload)
	if err != nil {
		return nil, err
	}
	entries := []map[string]any{}
	total, byQueue, senders, domains := 0, map[string]int{}, map[string]int{}, map[string]int{}
	err = eachMatching(f, func(m queueMessage) {
		byQueue[m.Queue]++
		s := m.Sender
		if s == "" {
			s = "<>"
		}
		if len(senders) < 10000 || senders[s] > 0 {
			senders[s]++
		}
		for _, r := range m.Recipients {
			if at := strings.LastIndex(r.Address, "@"); at >= 0 {
				d := strings.ToLower(r.Address[at+1:])
				if len(domains) < 10000 || domains[d] > 0 {
					domains[d]++
				}
			}
		}
	}, func(m queueMessage) {
		total++
		if len(entries) < queueShown {
			entries = append(entries, queueEntry(m))
		}
	})
	if err != nil {
		return nil, err
	}
	if payload["subjects"] == true { // in the time there is; the rest stays without
		until := time.Now().Add(20 * time.Second)
		for _, e := range entries {
			if time.Now().After(until) {
				break
			}
			subject, _ := queueSubject(e["id"].(string))
			e["subject"] = truncate(subject, 300)
		}
	}
	return map[string]any{"entries": entries, "count": total, "scanner": msScored(), "software": softwareNote("Postfix", postfixVersion(), postfixTested), "byQueue": byQueue, "topSenders": queueTop(senders, 10), "topDomains": queueTop(domains, 10)}, nil
}

// queueFilterFrom reads and bounds the filter fields of a request.
func queueFilterFrom(payload map[string]any) (queueFilter, error) {
	f := queueFilter{Queue: str(payload, "queue"), Sender: strings.ToLower(strings.TrimSpace(str(payload, "sender"))),
		Recipient: strings.ToLower(strings.TrimSpace(str(payload, "recipient"))), OlderHours: intValue(payload, "olderHours", 0),
		OlderMins: intValue(payload, "olderMinutes", 0), BouncesOnly: payload["bounces"] == true, Direction: str(payload, "direction"),
		Field: str(payload, "field"), Op: str(payload, "match"), Text: strings.ToLower(strings.TrimSpace(str(payload, "text"))), Not: payload["not"] == true}
	switch f.Queue {
	case "", "active", "deferred", "hold", "incoming", "maildrop":
	default:
		return f, errors.New("invalid queue")
	}
	if !slices.Contains([]string{"", "incoming", "outgoing"}, f.Direction) || !slices.Contains([]string{"", "contain", "begin", "end", "equal"}, f.Op) {
		return f, errors.New("invalid filter")
	}
	if f.Text == "" {
		f.Field, f.Op, f.Not = "", "", false
	} else if !slices.Contains([]string{"id", "from", "to", "subject"}, f.Field) { // unknown would match everything
		return f, errors.New("the text must be looked for in id, from, to or subject")
	}
	if payload["account"] == true {
		f.Account = &queueAccount{Domains: map[string]bool{}, Senders: map[string]bool{}}
		for _, d := range stringList(payload["senderDomains"]) {
			if !domainRE.MatchString(d) || len(f.Account.Domains) >= 5000 {
				return f, errors.New("invalid sender domain")
			}
			f.Account.Domains[strings.ToLower(d)] = true
		}
		for _, a := range stringList(payload["senders"]) {
			if !validEnvelopeRecipient(a) || len(f.Account.Senders) >= 5000 {
				return f, errors.New("invalid sender")
			}
			f.Account.Senders[strings.ToLower(a)] = true
		}
	}
	if len(f.Sender) > 320 || len(f.Recipient) > 320 || len(f.Text) > 320 || f.OlderHours < 0 || f.OlderHours > 100000 || f.OlderMins < 0 || f.OlderMins > 6000000 {
		return f, errors.New("invalid filter")
	}
	return f, nil
}

// queueTop: the n largest counts, most first; equal counts by name.
func queueTop(counts map[string]int, n int) []map[string]any {
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return counts[keys[i]] > counts[keys[j]] || (counts[keys[i]] == counts[keys[j]] && keys[i] < keys[j])
	})
	if len(keys) > n {
		keys = keys[:n]
	}
	out := []map[string]any{}
	for _, k := range keys {
		out = append(out, map[string]any{"name": k, "count": counts[k]})
	}
	return out
}

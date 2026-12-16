package main

// The Postfix queue (mail.queue: list, delete, hold, release, requeue, flush, and the same
// actions on every message a filter selects); the mail log search (mail.tracking) is in mail_tracking.go. The
// queue is read with postqueue -j and changed with postsuper.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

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
	BouncesOnly bool // null sender (MAILER-DAEMON)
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
	return f.Queue == "" && f.Sender == "" && f.Recipient == "" && f.OlderHours == 0 && !f.BouncesOnly && f.Account == nil
}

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
	if f.OlderHours > 0 && time.Since(time.Unix(m.Arrival, 0)) < time.Duration(f.OlderHours)*time.Hour {
		return false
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

// queueApply runs postsuper flag (-d delete, -h hold, -H release, -r requeue) on every message
// the filter selects, one queue at a time: a short queue ID may be reused by new mail in
// another queue between listing and acting.
func queueApply(flag string, f queueFilter) (int, error) {
	byQueue := map[string][]string{}
	n := 0
	err := eachQueued(func(m queueMessage) {
		if f.match(m) {
			byQueue[m.Queue] = append(byQueue[m.Queue], m.ID)
			n++
		}
	})
	if err != nil {
		return 0, err
	}
	for queue, ids := range byQueue {
		cmd := exec.Command("postsuper", flag, "-", queue)
		cmd.Stdin = strings.NewReader(strings.Join(ids, "\n") + "\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			return 0, errors.New(lastLines(string(out), 2))
		}
	}
	if n > 0 {
		queueCounted.Lock()
		queueCounted.at = time.Time{}
		queueCounted.Unlock()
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

var queueFlags = map[string]string{"delete": "-d", "hold": "-h", "release": "-H", "requeue": "-r"}

// mailQueue is the mail.queue op. One message by id (delete, requeue, hold, release), the
// whole queue (flush), every message a filter selects (bulk), or the list with totals.
func mailQueue(payload map[string]any) (map[string]any, error) {
	action := strings.ToLower(str(payload, "action"))
	id := strings.TrimSpace(str(payload, "id"))
	if id != "" && !queueIDRE.MatchString(id) {
		return nil, errors.New("invalid queue id")
	}
	switch action {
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
	case "bulk":
		// Every message the filter selects: delete, hold, release or requeue.
		op := str(payload, "op")
		flag, ok := queueFlags[op]
		if !ok {
			return nil, errors.New("op must be delete, hold, release or requeue")
		}
		if (op == "hold" || op == "release") && msScored() {
			return nil, errMSHold
		}
		f, err := queueFilterFrom(payload)
		if err != nil {
			return nil, err
		}
		if f.empty() && op == "delete" && payload["all"] != true {
			return nil, errors.New("deleting the whole queue needs all: true")
		}
		n, err := queueApply(flag, f)
		if err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "op": op, "count": n}, nil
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
	err = eachQueued(func(m queueMessage) {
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
		if !f.match(m) {
			return
		}
		total++
		if len(entries) >= 500 {
			return
		}
		rcpts, reason := []string{}, ""
		for _, r := range m.Recipients {
			rcpts = append(rcpts, r.Address)
			if reason == "" {
				reason = r.Reason
			}
		}
		entries = append(entries, map[string]any{"id": m.ID, "queue": m.Queue, "size": m.Size, "sender": s, "recipients": rcpts, "reason": truncate(reason, 300),
			"arrival": time.Unix(m.Arrival, 0).UTC().Format(time.RFC3339)})
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"entries": entries, "count": total, "byQueue": byQueue, "topSenders": queueTop(senders, 10), "topDomains": queueTop(domains, 10)}, nil
}

// queueFilterFrom reads and bounds the filter fields of a request.
func queueFilterFrom(payload map[string]any) (queueFilter, error) {
	f := queueFilter{Queue: str(payload, "queue"), Sender: strings.ToLower(strings.TrimSpace(str(payload, "sender"))),
		Recipient: strings.ToLower(strings.TrimSpace(str(payload, "recipient"))), OlderHours: intValue(payload, "olderHours", 0), BouncesOnly: payload["bounces"] == true}
	switch f.Queue {
	case "", "active", "deferred", "hold", "incoming", "maildrop":
	default:
		return f, errors.New("invalid queue")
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
	if len(f.Sender) > 320 || len(f.Recipient) > 320 || f.OlderHours < 0 || f.OlderHours > 100000 {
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

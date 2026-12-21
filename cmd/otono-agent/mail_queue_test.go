package main

import (
	"os"
	"strings"
	"testing"
)

func TestSoftwareNote(t *testing.T) {
	for installed, noted := range map[string]bool{"": false, "3.8.5": false, "3.7.9": false, "3.9.0": true, "3.10-snapshot": true, "4": true} {
		if got := softwareNote("Postfix", installed, "3.8"); (got != "") != noted {
			t.Errorf("%q: %q", installed, got)
		}
	}
}

// Works on real queued mail, but only on messages from OTONO_QUEUE_TEST_SENDER: queue at least three
// first, subjects ending in 1, 2 and 3, to an address in 192.0.2.0/24 so that they stay queued.
func TestMailQueueLive(t *testing.T) {
	sender := os.Getenv("OTONO_QUEUE_TEST_SENDER")
	if sender == "" {
		t.Skip("set OTONO_QUEUE_TEST_SENDER")
	}
	list := func(more map[string]any) []map[string]any {
		t.Helper()
		payload := map[string]any{"action": "list", "sender": sender, "subjects": true}
		for k, v := range more {
			payload[k] = v
		}
		r, err := mailQueue(payload)
		if err != nil {
			t.Fatal(err)
		}
		return r["entries"].([]map[string]any)
	}
	all := list(nil)
	if len(all) < 3 {
		t.Fatalf("%d messages queued", len(all))
	}
	one := list(map[string]any{"field": "subject", "match": "end", "text": "2"})
	if len(one) != 1 || !strings.HasSuffix(one[0]["subject"].(string), "2") {
		t.Fatalf("by subject: %v", one)
	}
	id := one[0]["id"].(string)
	view, err := mailQueue(map[string]any{"action": "view", "id": id})
	if err != nil {
		t.Fatal(err)
	}
	if text := view["view"].(map[string]any)["text"].(string); !strings.Contains(text, "body 2") || len(view["log"].([]string)) == 0 || !strings.Contains(view["envelope"].(string), sender) {
		t.Errorf("view: %v", view)
	}
	pick := func(arrival any) map[string]any {
		return map[string]any{"action": "selected", "op": "delete", "selected": []any{map[string]any{"id": id, "arrival": arrival}}}
	}
	if r, err := mailQueue(pick("2020-01-01T00:00:00Z")); err != nil || r["count"] != 0 || len(list(nil)) != len(all) {
		t.Errorf("a message of another time was deleted: %v %v", r, err)
	}
	if r, err := mailQueue(pick(one[0]["arrival"])); err != nil || r["count"] != 1 || len(list(nil)) != len(all)-1 {
		t.Errorf("delete selected: %v %v", r, err)
	}
	if _, err := mailQueue(map[string]any{"action": "bulk", "op": "deliver", "sender": sender}); err != nil {
		t.Errorf("deliver: %v", err)
	}
	if r, err := mailQueue(map[string]any{"action": "bulk", "op": "delete", "sender": sender}); err != nil || len(list(nil)) != 0 {
		t.Errorf("delete all found: %v %v", r, err)
	}
}

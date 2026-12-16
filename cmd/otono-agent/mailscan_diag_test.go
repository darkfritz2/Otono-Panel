package main

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestMailStats(t *testing.T) {
	dir := mailScanLogDir
	mailScanLogDir = t.TempDir()
	defer func() { mailScanLogDir = dir }()
	mailStatsCache.Lock()
	clear(mailStatsCache.m)
	mailStatsCache.Unlock()
	lines := []scanMeta{
		{Domain: "a.test", Sender: "x@spam.example", Verdict: "high", Action: "quarantined", ClientIP: "203.0.113.5"},
		{Domain: "a.test", Sender: "x@spam.example", Verdict: "high", Action: "released"},
		{Domain: "a.test", Sender: "", From: "f@ok.example", Verdict: "clean", Action: "delivered", ClientIP: "203.0.113.6"},
		{Domain: "a.test", Sender: "y@ok.example", Verdict: "rule", Action: "delivered"},
		{Domain: "a.test", Sender: "y@ok.example", Verdict: "attachment", Action: "junk"},
		{Domain: "b.test", Sender: "z@ok.example", Verdict: "low", Action: "junk"},
		{Domain: "", Sender: "me@a.test", Verdict: "unscanned", Action: "relayed"},
	}
	f, err := os.Create(mailScanLogDir + "/" + time.Now().UTC().Format("2006-01-02") + ".jsonl")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range lines {
		raw, _ := json.Marshal(m)
		f.Write(append(raw, '\n'))
	}
	f.Close()

	out, err := mailStats(map[string]any{"days": 7}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tot := out["totals"].(statDay)
	if tot.Clean != 2 || tot.High != 1 || tot.Blocked != 1 || tot.Spam != 1 || tot.Relayed != 1 || tot.Released != 1 || tot.Quarantined != 1 || tot.Junk != 2 {
		t.Errorf("admin totals %+v", tot)
	}
	if len(out["series"].([]statDay)) != 7 || out["topClients"] == nil {
		t.Error("admin series or top clients missing")
	}

	acct, _ := mailStats(map[string]any{"days": 7}, map[string]bool{"a.test": true})
	at := acct["totals"].(statDay)
	if at.Relayed != 0 || at.Spam != 0 || at.Clean != 2 || at.High != 1 {
		t.Errorf("account totals %+v", at)
	}
	for _, k := range []string{"topClients", "topOutbound", "topRecipientDomains"} {
		if _, ok := acct[k]; ok {
			t.Errorf("account got %s", k)
		}
	}
	top := acct["topSenderDomains"].([]map[string]any)
	if len(top) == 0 || top[0]["name"] != "ok.example" {
		t.Errorf("sender domains %v", top)
	} // the From domain stands in for a null sender
}

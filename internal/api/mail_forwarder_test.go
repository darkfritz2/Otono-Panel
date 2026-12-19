package api

import (
	"net/http/httptest"
	"testing"

	"otonopanel/v3/internal/store"
)

// A limited user with the email area only must not run a program through a forwarder, neither
// one by one nor from a CSV file. The refusal comes before any database use.
func TestPipeForwarderNeedsFullArea(t *testing.T) {
	r := withGrant(httptest.NewRequest("POST", "/", nil), store.User{}, &accountGrant{accountID: 1, areas: map[string]bool{"mail": true}})
	if _, _, status, problem := (&Server{}).checkForwarder(r, 1, "a.test", "x@a.test", "|/home/u/bin/p"); status != 403 || problem == "" {
		t.Fatalf("single: status %d, %q", status, problem)
	}
	rows := []*mailCSVRow{{cells: []string{"x@a.test", "|/home/u/bin/p", ""}}}
	(&Server{}).checkForwarderRows(r, rows, map[string]int64{"a.test": 1})
	if rows[0].Error == "" {
		t.Fatal("CSV: a pipe forwarder was accepted")
	}
}

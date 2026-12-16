package store

import "testing"

func TestSieveQuote(t *testing.T) {
	if got := SieveQuote("a\"b\\c\r\nd"); got != `a\"b\\c d` {
		t.Errorf("one line: %q", got)
	}
	if got := SieveQuoteText("Hello\r\nWe are \"away\""); got != "Hello\nWe are \\\"away\\\"" {
		t.Errorf("text: %q", got)
	}
}

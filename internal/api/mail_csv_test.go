package api

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseMailCSV(t *testing.T) {
	// Excel: the UTF-8 mark, semicolons, quotes around a separator and a doubled quote.
	rows, err := parseMailCSV("\ufeffEmail;Password;Quota\r\ninfo@a.test;\"pa;ss\"\"word\";100\r\n\r\nsales@a.test;;\r\n")
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows %v err %v", rows, err)
	}
	if rows[0].cells[0] != "info@a.test" || rows[0].cells[1] != `pa;ss"word` || rows[0].cells[2] != "100" || rows[0].Line != 2 || rows[1].Line != 4 {
		t.Fatalf("got %+v %+v", rows[0], rows[1])
	}
	rows, _ = parseMailCSV("sep=;\na@a.test;b,c,d@b.test\n")
	if len(rows) != 1 || rows[0].cells[1] != "b,c,d@b.test" {
		t.Fatalf("sep line: %+v", rows)
	}
	if rows, _ = parseMailCSV("a@a.test,x\tb\nb@a.test"); len(rows) != 2 || rows[0].cells[1] != "x\tb" || len(rows[1].cells) != 3 {
		t.Fatalf("comma: %+v", rows)
	}
	// One bad line does not hide the good ones.
	rows, err = parseMailCSV("a@a.test,x\nb@a.test,\"y\" z\nc@a.test,w\n")
	if err != nil || len(rows) != 3 || rows[1].Error == "" || rows[1].Line != 2 || rows[2].cells[0] != "c@a.test" {
		t.Fatalf("bad quotes: %v %v", rows, err)
	}
	if _, err = parseMailCSV(strings.Repeat("a@a.test\n", mailCSVMaxLines+1)); err == nil {
		t.Fatal("too many lines accepted")
	}
	if _, err = parseMailCSV(strings.Repeat("a", mailCSVMaxBytes+1)); err == nil {
		t.Fatal("too large a file accepted")
	}
	// The preview never repeats a password from the file.
	rows, _ = parseMailCSV("a@a.test,topsecret1\n")
	rows[0].password = rows[0].cells[1]
	if raw, _ := json.Marshal(rows); strings.Contains(string(raw), "topsecret1") {
		t.Fatalf("password in the answer: %s", raw)
	}
	for i := 0; i < 200; i++ {
		if p := generatedMailPassword(); strings.ContainsAny(p[:1], "-_=+@") || mailboxProblem("a", p) != "" {
			t.Fatalf("generated password %q", p)
		}
	}
}

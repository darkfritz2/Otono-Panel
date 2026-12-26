package containers

import (
	"strings"
	"testing"
)

// shown writes a node in one unambiguous line.
func shown(n *yamlNode) string {
	parts := []string{}
	switch n.kind {
	case yamlNull:
		return "null"
	case yamlText:
		return "<" + n.text + ">"
	case yamlList:
		for _, item := range n.items {
			parts = append(parts, shown(item))
		}
		return "[" + strings.Join(parts, " ") + "]"
	}
	for i, key := range n.keys {
		parts = append(parts, key+"="+shown(n.items[i]))
	}
	return "{" + strings.Join(parts, " ") + "}"
}

func TestParseYAML(t *testing.T) {
	for text, want := range map[string]string{
		"a: 1\nb: yes\nc: 1.10\nd:\ne: ~\nf: ''\ng: \"null\"":  "{a=<1> b=<yes> c=<1.10> d=null e=null f=<> g=<null>}",
		"---\n# head\na:\n  b: x # note\n\n  c: y#z\nd: e\r\n": "{a={b=<x> c=<y#z>} d=<e>}",
		"p:\n- 1:2\n- \"3\"\nq:\n  - x\nr: s":                  "{p=[<1:2> <3>] q=[<x>] r=<s>}",
		"l:\n  - k: 1\n    m: 2\n  - k: 3\n  -\n    n: 4\n  -": "{l=[{k=<1> m=<2>} {k=<3>} {n=<4>} null]}",
		"- - a\n  - b\n- c":                            "[[<a> <b>] <c>]",
		`a: [x, "y, z", 'it''s', [q], {r: s}, ]`:       "{a=[<x> <y, z> <it's> [<q>] {r=<s>}]}",
		`a: {b: c:d, "e f": , g: http://x/#y} # note`:  "{a={b=<c:d> e f=null g=<http://x/#y>}}",
		`a: "q\"\\ # no: comment" # yes`:               `{a=<q"\ # no: comment>}`,
		"a: it's\nb: x-y -z\nc: -1\nd: a [b] {c}":      "{a=<it's> b=<x-y -z> c=<-1> d=<a [b] {c}>}",
		"\"k e y\": v\n'x: y': z\nA=b: c\nu: http://h": "{k e y=<v> x: y=<z> A=b=<c> u=<http://h>}",
		"- \"a: b\"\n- 'c'":                            "[<a: b> <c>]",
		"a: []\nb: {}":                                 "{a=[] b={}}",
	} {
		n, err := parseYAML(text)
		if err != nil {
			t.Errorf("%q: %v", text, err)
		} else if got := shown(n); got != want {
			t.Errorf("%q\n got %s\nwant %s", text, got, want)
		}
	}
	for name, text := range map[string]string{
		"anchor": "a: &x 1", "alias": "a: *x", "anchor on a map": "a: &x\n  b: 1", "tag": "a: !!int 1", "merge": "a:\n  <<: b", "merge in braces": "a: {<<: b}",
		"block text": "a: |\n  x", "folded text": "a: >-\n  x", "value goes on": "a: b\n  c", "quote goes on": "a: \"b\n  c\"", "list goes on": "a: [b,\n  c]",
		"tab": "a:\n\tb: 1", "two documents": "a: 1\n---\nb: 2", "end mark": "a: 1\n...", "directive": "%YAML 1.2\n---\na: 1",
		"twice": "a: 1\na: 2", "twice, quoted": "a: 1\n\"a\": 2", "twice in braces": "{a: 1, a: 2}", "colon in a value": "a: b: c", "complex key": "? a\n: b",
		"less indented": "a:\n    b: 1\n  c: 2", "more indented": "a:\n  b: 1\n    c: 2", "key after a list": "a:\n  - b\n  c: 1", "item after a key": "a: 1\n- b",
		"text after a quote": "a: \"b\" c", "comment without a space": "a: \"b\"#c", "escape": `a: "b\n"`, "no value": "abc", "empty": "\n# x\n", "bracket": "a: [b", "brace": "a: {b", "no comma": "a: [\"b\" \"c\"]",
		"control character": "a: \x01", "line separator": "a: b\u2028c: d", "not UTF-8": "a: \xff", "alias in brackets": "a: [*x]", "at": "a: @b",
		"deep brackets": "a: " + strings.Repeat("[", 5000), "deep lists": strings.Repeat("- ", 5000) + "a",
	} {
		if n, err := parseYAML(text); err == nil {
			t.Errorf("accepted: %s as %s", name, shown(n))
		}
	}
}

func FuzzParseYAML(f *testing.F) {
	f.Add("a:\n  - b: [c, {d: 'e'}]\n    f: \"g\" # h\n")
	f.Add("services: {x: {image: y}}")
	f.Fuzz(func(t *testing.T, text string) {
		_, _ = parseYAML(text) // no panic, no endless loop
		_, _ = ParseCompose(text)
	})
}

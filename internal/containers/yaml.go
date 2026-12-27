package containers

// A reader for the part of YAML that compose files use: maps and lists by indentation, plain and
// quoted text on one line, [a, b] and {a: b} on one line, comments. Everything else (anchors, aliases,
// tags, merge keys, text over several lines, a second document) is refused by name, so nothing can
// expand and nothing is read differently from what a full YAML reader would see. Every value stays the
// text that is in the file: 1.10 and yes are not turned into a number or a boolean.

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

const yamlMaxDepth = 20

type yamlKind int

const (
	yamlText yamlKind = iota
	yamlNull
	yamlMap
	yamlList
)

// yamlNode is one value. keys and items go together in a map.
type yamlNode struct {
	kind  yamlKind
	text  string
	line  int
	keys  []string
	items []*yamlNode
}

func (n *yamlNode) get(key string) *yamlNode {
	for i, k := range n.keys {
		if k == key {
			return n.items[i]
		}
	}
	return nil
}

// maxYAMLKeys is far above what a compose file needs in one block (services, variables, labels).
const maxYAMLKeys = 500

func (n *yamlNode) add(key string, value *yamlNode, line int) error {
	if key == "<<" {
		return yamlError(line, "merge keys (<<) are not supported")
	}
	if n.get(key) != nil {
		return yamlError(line, "%s is there twice", key)
	}
	// get reads every key: without a limit a file of thousands of keys costs seconds of processor.
	if len(n.keys) >= maxYAMLKeys {
		return yamlError(line, "more than %d entries in one block", maxYAMLKeys)
	}
	n.keys, n.items = append(n.keys, key), append(n.items, value)
	return nil
}

func yamlError(line int, format string, args ...any) error {
	return fmt.Errorf("line %d: %s", line, fmt.Sprintf(format, args...))
}

type yamlLine struct {
	number, indent int
	text           string // without the indentation and the spaces at the end
}

type yamlReader struct {
	lines []yamlLine
	at    int
}

// parseYAML reads one document.
func parseYAML(text string) (*yamlNode, error) {
	if !utf8.ValidString(text) {
		return nil, fmt.Errorf("the file is not UTF-8 text")
	}
	r, started := &yamlReader{}, false
	for i, raw := range strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n") {
		raw = strings.TrimSuffix(raw, "\r")
		if strings.ContainsFunc(raw, func(c rune) bool {
			return c < ' ' || c == 0x7f || c == 0x85 || c == 0x2028 || c == 0x2029 || c == 0xfeff
		}) {
			return nil, yamlError(i+1, "a tab or another control character: use spaces")
		}
		line := strings.TrimLeft(raw, " ")
		indent := len(raw) - len(line)
		line = strings.TrimRight(line, " ")
		if line == "" || line[0] == '#' {
			continue
		}
		if indent == 0 && line == "---" && len(r.lines) == 0 && !started {
			started = true
			continue
		}
		if indent == 0 && (strings.HasPrefix(line, "---") || strings.HasPrefix(line, "...") || line[0] == '%') {
			return nil, yamlError(i+1, "only one plain document is supported")
		}
		r.lines = append(r.lines, yamlLine{i + 1, indent, line})
	}
	if len(r.lines) == 0 {
		return nil, fmt.Errorf("the file is empty")
	}
	root, err := r.block(r.lines[0].indent, 0)
	if err != nil {
		return nil, err
	}
	if r.at < len(r.lines) {
		return nil, yamlError(r.lines[r.at].number, "the indentation does not fit the lines above")
	}
	return root, nil
}

func isYAMLItem(text string) bool { return text == "-" || strings.HasPrefix(text, "- ") }

// block reads the map or list whose lines start at indent, from the current line on.
func (r *yamlReader) block(indent, depth int) (*yamlNode, error) {
	first := r.lines[r.at]
	if depth > yamlMaxDepth {
		return nil, yamlError(first.number, "nested too deeply")
	}
	n := &yamlNode{kind: yamlMap, line: first.number}
	if isYAMLItem(first.text) {
		n.kind = yamlList
	}
	for r.at < len(r.lines) && r.lines[r.at].indent == indent {
		l := r.lines[r.at]
		if isYAMLItem(l.text) != (n.kind == yamlList) {
			if n.kind == yamlList {
				return n, nil // the list was at the indentation of the map around it
			}
			return nil, yamlError(l.number, "a list item between the keys of a map")
		}
		if n.kind == yamlList {
			value, err := r.item(l, depth)
			if err != nil {
				return nil, err
			}
			n.items = append(n.items, value)
			continue
		}
		key, rest, ok, err := yamlKey(l.text, l.number)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, yamlError(l.number, "expected a key and a colon")
		}
		r.at++
		value, err := r.value(rest, l, indent, depth)
		if err != nil {
			return nil, err
		}
		if err := n.add(key, value, l.number); err != nil {
			return nil, err
		}
	}
	if r.at < len(r.lines) && r.lines[r.at].indent > indent {
		return nil, yamlError(r.lines[r.at].number, "the indentation does not fit the lines above")
	}
	return n, nil
}

// item reads one list item. "- key: value" starts a map whose other keys stand below the first one.
func (r *yamlReader) item(l yamlLine, depth int) (*yamlNode, error) {
	rest := strings.TrimLeft(l.text[1:], " ")
	nested := isYAMLItem(rest)
	if !nested && rest != "" && rest[0] != '#' {
		_, _, isMap, err := yamlKey(rest, l.number)
		if err != nil {
			return nil, err
		}
		nested = isMap
	}
	if nested {
		indent := l.indent + len(l.text) - len(rest)
		r.lines[r.at] = yamlLine{l.number, indent, rest}
		return r.block(indent, depth+1)
	}
	r.at++
	return r.value(rest, l, l.indent, depth)
}

// value reads what follows a key or a dash: a value on the same line, or the block below it.
func (r *yamlReader) value(rest string, l yamlLine, indent, depth int) (*yamlNode, error) {
	if rest != "" && rest[0] != '#' {
		n, err := yamlInline(rest, l.number)
		if err == nil && r.at < len(r.lines) && r.lines[r.at].indent > indent {
			err = yamlError(r.lines[r.at].number, "a value over several lines is not supported: write it on one line")
		}
		return n, err
	}
	if r.at < len(r.lines) {
		next := r.lines[r.at]
		// A list may stand at the indentation of its key.
		if next.indent > indent || next.indent == indent && isYAMLItem(next.text) && !isYAMLItem(l.text) {
			return r.block(next.indent, depth+1)
		}
	}
	return &yamlNode{kind: yamlNull, line: l.number}, nil
}

// yamlKey splits "key: rest". ok is false when the text is no map entry.
func yamlKey(text string, line int) (key, rest string, ok bool, err error) {
	if text[0] == '"' || text[0] == '\'' {
		p := &yamlFlow{text: text, line: line}
		if key, err = p.quoted(); err != nil {
			return "", "", false, err
		}
		rest = strings.TrimLeft(p.text[p.at:], " ")
		if !strings.HasPrefix(rest, ":") || rest != ":" && rest[1] != ' ' {
			return "", "", false, nil
		}
		return key, strings.TrimLeft(rest[1:], " "), true, nil
	}
	if text[0] == '[' || text[0] == '{' { // a value; yamlInline reads it
		return "", "", false, nil
	}
	end := strings.Index(text, ": ")
	if comment := strings.Index(text, " #"); comment >= 0 && (end < 0 || comment < end) {
		text, end = strings.TrimRight(text[:comment], " "), -1
	}
	if end < 0 {
		if !strings.HasSuffix(text, ":") {
			return "", "", false, nil
		}
		end = len(text) - 1
	}
	key, rest = strings.TrimRight(text[:end], " "), strings.TrimLeft(text[end+1:], " ")
	if err = yamlPlain(key, line); err != nil {
		return "", "", false, err
	}
	return key, rest, true, nil
}

// yamlPlain refuses unquoted text that means something else in YAML than itself.
func yamlPlain(text string, line int) error {
	if text == "" {
		return yamlError(line, "an empty name or value")
	}
	switch text[0] {
	case '&', '*':
		return yamlError(line, "anchors and aliases (& and *) are not supported: write the text out, or in quotes")
	case '!':
		return yamlError(line, "tags (!) are not supported")
	case '|', '>':
		return yamlError(line, "text over several lines (| and >) is not supported")
	case '%', '@', '`', ',', ']', '}', '[', '{', '#', '"', '\'':
		return yamlError(line, "put text that starts with %c in quotes", text[0])
	case '?', ':', '-':
		if len(text) == 1 || text[1] == ' ' {
			return yamlError(line, "put text that starts with %c in quotes", text[0])
		}
	}
	if strings.Contains(text, ": ") || strings.HasSuffix(text, ":") {
		return yamlError(line, "put text with a colon and a space in quotes")
	}
	return nil
}

func yamlScalar(text string, line int) *yamlNode {
	if text == "~" || text == "null" || text == "Null" || text == "NULL" {
		return &yamlNode{kind: yamlNull, line: line}
	}
	return &yamlNode{text: text, line: line}
}

// yamlInline reads a value that ends on its line, with or without a comment after it.
func yamlInline(text string, line int) (*yamlNode, error) {
	if !strings.ContainsRune(`"'[{`, rune(text[0])) {
		if comment := strings.Index(text, " #"); comment >= 0 {
			text = strings.TrimRight(text[:comment], " ")
		}
		if err := yamlPlain(text, line); err != nil {
			return nil, err
		}
		return yamlScalar(text, line), nil
	}
	p := &yamlFlow{text: text, line: line}
	n, err := p.node(0)
	if err != nil {
		return nil, err
	}
	after := p.text[p.at:]
	if trimmed := strings.TrimLeft(after, " "); trimmed != "" && (trimmed[0] != '#' || trimmed == after) {
		return nil, yamlError(line, "unexpected text after the value")
	}
	return n, nil
}

// yamlFlow reads quoted text and the [a, b] and {a: b} forms inside one line.
type yamlFlow struct {
	text     string
	at, line int
}

func (p *yamlFlow) spaces() {
	for p.at < len(p.text) && p.text[p.at] == ' ' {
		p.at++
	}
}

func (p *yamlFlow) next() byte {
	p.spaces()
	if p.at == len(p.text) {
		return 0
	}
	return p.text[p.at]
}

func (p *yamlFlow) quoted() (string, error) {
	quote := p.text[p.at]
	out := &strings.Builder{}
	for i := p.at + 1; i < len(p.text); i++ {
		switch c := p.text[i]; {
		case c == quote && quote == '\'' && i+1 < len(p.text) && p.text[i+1] == '\'':
			out.WriteByte('\'')
			i++
		case c == quote:
			p.at = i + 1
			return out.String(), nil
		case c == '\\' && quote == '"':
			i++
			if i == len(p.text) || !strings.ContainsRune(`"\/`, rune(p.text[i])) {
				return "", yamlError(p.line, `only \" and \\ are supported in double quotes: use single quotes`)
			}
			out.WriteByte(p.text[i])
		default:
			out.WriteByte(c)
		}
	}
	return "", yamlError(p.line, "the quote is not closed on its line")
}

// plain reads unquoted text up to a character that ends it inside brackets.
func (p *yamlFlow) plain() (string, error) {
	start := p.at
	for p.at < len(p.text) && !strings.ContainsRune(",[]{}", rune(p.text[p.at])) {
		if p.text[p.at] == ':' && (p.at+1 == len(p.text) || strings.ContainsRune(" ,[]{}", rune(p.text[p.at+1]))) {
			break
		}
		if p.text[p.at] == '#' && p.at > start && p.text[p.at-1] == ' ' {
			return "", yamlError(p.line, "the bracket is not closed on its line")
		}
		p.at++
	}
	text := strings.TrimRight(p.text[start:p.at], " ")
	return text, yamlPlain(text, p.line)
}

func (p *yamlFlow) node(depth int) (*yamlNode, error) {
	if depth > yamlMaxDepth {
		return nil, yamlError(p.line, "nested too deeply")
	}
	open := p.next()
	switch open {
	case 0:
		return nil, yamlError(p.line, "the bracket is not closed on its line")
	case '"', '\'':
		text, err := p.quoted()
		return &yamlNode{text: text, line: p.line}, err
	case '[', '{':
	default:
		text, err := p.plain()
		return yamlScalar(text, p.line), err
	}
	n, end := &yamlNode{kind: yamlList, line: p.line}, byte(']')
	if open == '{' {
		n.kind, end = yamlMap, '}'
	}
	p.at++
	for {
		if p.next() == end {
			p.at++
			return n, nil
		}
		if open == '[' {
			value, err := p.node(depth + 1)
			if err != nil {
				return nil, err
			}
			n.items = append(n.items, value)
		} else if err := p.entry(n, depth); err != nil {
			return nil, err
		}
		switch p.next() {
		case ',':
			p.at++
		case end:
		default:
			return nil, yamlError(p.line, "expected a comma or the closing bracket on the same line")
		}
	}
}

// entry reads "key: value" inside braces.
func (p *yamlFlow) entry(n *yamlNode, depth int) error {
	var key string
	var err error
	if c := p.next(); c == '"' || c == '\'' {
		key, err = p.quoted()
	} else if c == 0 {
		err = yamlError(p.line, "the bracket is not closed on its line")
	} else {
		key, err = p.plain()
	}
	if err != nil {
		return err
	}
	if p.next() != ':' {
		return yamlError(p.line, "expected a colon after %s", key)
	}
	p.at++
	value := &yamlNode{kind: yamlNull, line: p.line}
	if c := p.next(); c != ',' && c != '}' {
		if value, err = p.node(depth + 1); err != nil {
			return err
		}
	}
	return n.add(key, value, p.line)
}

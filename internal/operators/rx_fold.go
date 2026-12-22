// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Go's (?i) folds by Unicode, so U+212A and U+017F act as k and s. PCRE without
// UTF mode folds only A-Z. asciiFold rewrites a (?i) expression into one that
// folds ASCII letters only and no longer uses the i flag.
// hasUnicodeOrOctalEscape reports a \p, \P or \0-\7 escape; an escaped
// backslash before those letters does not count.
func hasUnicodeOrOctalEscape(expr string) bool {
	for i := 0; i+1 < len(expr); i++ {
		if expr[i] != '\\' {
			continue
		}
		i++
		if c := expr[i]; c == 'p' || c == 'P' || (c >= '0' && c <= '7') {
			return true
		}
	}
	return false
}

func asciiFold(expr string) string {
	if !strings.Contains(expr, "(?") {
		return expr
	}
	// The rewrite does not model Unicode classes or octal escapes: keep Go's folding.
	if strings.Contains(expr, "[:^") || hasUnicodeOrOctalEscape(expr) {
		return expr
	}
	f := &folder{expr: expr}
	for f.i < len(expr) {
		switch c := expr[f.i]; c {
		case '\\':
			f.escape()
		case '[':
			f.class()
		case '(':
			f.group()
		case ')':
			f.pop()
			f.b.WriteByte(c)
			f.i++
		default:
			f.letter(c)
			f.i++
		}
	}
	if !f.changed {
		return expr
	}
	out := f.b.String()
	if _, err := syntax.Parse(expr, syntax.Perl); err == nil {
		if _, err := syntax.Parse(out, syntax.Perl); err != nil {
			return expr
		}
	}
	return out
}

type folder struct {
	expr    string
	i       int
	b       strings.Builder
	fold    bool
	stack   []bool
	changed bool
}

func isASCIILetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

func (f *folder) pop() {
	if n := len(f.stack); n > 0 {
		f.fold = f.stack[n-1]
		f.stack = f.stack[:n-1]
	}
}

// letter writes one literal byte, as a two-letter set when folding.
func (f *folder) letter(c byte) {
	if f.fold && isASCIILetter(c) {
		f.b.WriteString("[" + string(c|0x20) + string(c&^0x20) + "]")
		return
	}
	f.b.WriteByte(c)
}

func (f *folder) group() {
	e := f.expr
	f.stack = append(f.stack, f.fold)
	if f.i+1 >= len(e) || e[f.i+1] != '?' {
		f.b.WriteByte('(')
		f.i++
		return
	}
	k := f.i + 2
	if strings.HasPrefix(e[k:], "P<") || strings.HasPrefix(e[k:], "<") {
		end := strings.IndexByte(e[k:], '>')
		if end == -1 {
			end = len(e) - k - 1
		}
		f.b.WriteString(e[f.i : k+end+1])
		f.i = k + end + 1
		return
	}
	for k < len(e) && (e[k] == '-' || isASCIILetter(e[k])) {
		k++
	}
	if k >= len(e) || (e[k] != ':' && e[k] != ')') {
		f.b.WriteString(e[f.i:k])
		f.i = k
		return
	}
	on, off, _ := strings.Cut(e[f.i+2:k], "-")
	next := f.fold
	if strings.Contains(on, "i") {
		next = true
	}
	if strings.Contains(off, "i") {
		next = false
	}
	if next != f.fold || strings.ContainsAny(e[f.i+2:k], "i") {
		f.changed = true
	}
	flags := strings.ReplaceAll(on, "i", "")
	if off = strings.ReplaceAll(off, "i", ""); off != "" {
		flags += "-" + off
	}
	if e[k] == ')' {
		f.stack = f.stack[:len(f.stack)-1]
		f.fold = next
		if flags != "" {
			f.b.WriteString("(?" + flags + ")")
		}
	} else {
		f.fold = next
		f.b.WriteString("(?" + flags + ":")
	}
	f.i = k + 1
}

// escapeValue reads the code point of \xHH or \x{H...} at e[i:] (i is at the backslash).
func escapeValue(e string, i int) (v rune, end int, ok bool) {
	if i+2 >= len(e) {
		return 0, i, false
	}
	if e[i+2] == '{' {
		c := strings.IndexByte(e[i:], '}')
		if c == -1 {
			return 0, i, false
		}
		n, err := strconv.ParseUint(e[i+3:i+c], 16, 32)
		return rune(n), i + c + 1, err == nil
	}
	if i+4 > len(e) {
		return 0, i, false
	}
	n, err := strconv.ParseUint(e[i+2:i+4], 16, 8)
	return rune(n), i + 4, err == nil
}

func (f *folder) escape() {
	e := f.expr
	if f.i+1 >= len(e) {
		f.b.WriteByte('\\')
		f.i++
		return
	}
	switch n := e[f.i+1]; n {
	case 'Q':
		body := e[f.i+2:]
		end := strings.Index(body, `\E`)
		next := len(e)
		if end != -1 {
			body = body[:end]
			next = f.i + 2 + end + 2
		}
		if !f.fold {
			f.b.WriteString(e[f.i:next])
		} else {
			f.changed = true
			for _, r := range body {
				if r < utf8.RuneSelf && isASCIILetter(byte(r)) {
					f.letter(byte(r))
				} else {
					f.b.WriteString(regexp.QuoteMeta(string(r)))
				}
			}
		}
		f.i = next
	case 'x':
		v, end, ok := escapeValue(e, f.i)
		if !ok {
			f.b.WriteString(e[f.i : f.i+2])
			f.i += 2
			return
		}
		if f.fold && v < utf8.RuneSelf && isASCIILetter(byte(v)) {
			f.changed = true
			f.letter(byte(v))
		} else {
			f.b.WriteString(e[f.i:end])
		}
		f.i = end
	case 'p', 'P':
		end := f.i + 3
		if f.i+2 < len(e) && e[f.i+2] == '{' {
			if c := strings.IndexByte(e[f.i:], '}'); c != -1 {
				end = f.i + c + 1
			}
		}
		if end > len(e) {
			end = len(e)
		}
		f.b.WriteString(e[f.i:end])
		f.i = end
	default:
		f.b.WriteString(e[f.i : f.i+2])
		f.i += 2
	}
}

// classItem reads one member of a bracket expression at e[j:]. isSet is true for \d, \pL and the like.
func classItem(e string, j int) (v rune, end int, isSet bool) {
	if e[j] != '\\' || j+1 >= len(e) {
		r, size := utf8.DecodeRuneInString(e[j:])
		return r, j + size, false
	}
	switch n := e[j+1]; n {
	case 'x':
		if v, end, ok := escapeValue(e, j); ok {
			return v, end, false
		}
		return 0, j + 2, true
	case 'p', 'P':
		end := j + 3
		if j+2 < len(e) && e[j+2] == '{' {
			if c := strings.IndexByte(e[j:], '}'); c != -1 {
				end = j + c + 1
			}
		}
		return 0, min(end, len(e)), true
	case 'd', 'D', 's', 'S', 'w', 'W':
		return 0, j + 2, true
	case 'a':
		return 7, j + 2, false
	case 'f':
		return 12, j + 2, false
	case 'n':
		return 10, j + 2, false
	case 'r':
		return 13, j + 2, false
	case 't':
		return 9, j + 2, false
	case 'v':
		return 11, j + 2, false
	default:
		if isASCIILetter(n) {
			return 0, j + 2, true
		}
		return rune(n), j + 2, false
	}
}

func (f *folder) class() {
	e := f.expr
	j := f.i + 1
	f.b.WriteByte('[')
	if j < len(e) && e[j] == '^' {
		f.b.WriteByte('^')
		j++
	}
	var extra strings.Builder
	for first := true; ; first = false {
		if j >= len(e) {
			f.i = j
			return
		}
		if e[j] == ']' && !first {
			break
		}
		if strings.HasPrefix(e[j:], "[:") {
			// "[:]" is not a class name, as in regexp/syntax.
			if end := strings.Index(e[j+2:], ":]"); end != -1 {
				end += 2
				name := e[j : j+end+2]
				if f.fold && (name == "[:upper:]" || name == "[:lower:]") {
					name = "[:alpha:]"
					f.changed = true
				}
				f.b.WriteString(name)
				j += end + 2
				continue
			}
		}
		lo, end, isSet := classItem(e, j)
		f.b.WriteString(e[j:end])
		j = end
		hi := lo
		if !isSet && j+1 < len(e) && e[j] == '-' && e[j+1] != ']' {
			var hiSet bool
			hi, end, hiSet = classItem(e, j+1)
			if hiSet {
				hi = lo
			}
			f.b.WriteString(e[j:end])
			j = end
		}
		if f.fold && !isSet {
			for _, p := range [...]struct{ from, to, shift rune }{{'a', 'z', -32}, {'A', 'Z', 32}} {
				if a, z := max(lo, p.from), min(hi, p.to); a <= z {
					extra.WriteString(string(a+p.shift) + "-" + string(z+p.shift))
					f.changed = true
				}
			}
		}
	}
	f.b.WriteString(extra.String())
	f.b.WriteByte(']')
	f.i = j + 1
}

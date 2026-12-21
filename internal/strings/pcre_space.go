// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package strings

import (
	"regexp/syntax"
	"strings"
)

// Go's RE2 \s lacks the vertical tab that PCRE's \s includes, and RE2's \v
// matches only 0x0B instead of PCRE's vertical whitespace class
// (LF, VT, FF, CR, NEL U+0085, LS U+2028, PS U+2029).
// Four-digit \x{0084}/\x{0085}/\x{0086} escapes are used intentionally so
// callers that inspect two-digit byte escapes (e.g. \x85) treat them as
// Unicode code points rather than raw non-UTF-8 bytes.
const (
	pcreSpaceRanges     = `\x20\t-\r`
	pcreNonSpaceRanges  = `\x00-\x08\x0e-\x1f!-\x{10ffff}`
	pcreVSpaceRanges    = `\n-\r\x{0085}\x{2028}\x{2029}`
	pcreNonVSpaceRanges = `\x00-\x09\x0e-\x{0084}\x{0086}-\x{2027}\x{202a}-\x{10ffff}`
)

// PCRESpaceClasses rewrites \s, \S, \v and \V so they match PCRE's whitespace
// classes under Go's RE2 engine. Escaped backslashes, \Q...\E and [:name:]
// are copied as they are. If the result does not parse where the input did,
// the input is returned unchanged.
func PCRESpaceClasses(expr string) string {
	if !strings.Contains(expr, `\s`) &&
		!strings.Contains(expr, `\S`) &&
		!strings.Contains(expr, `\v`) &&
		!strings.Contains(expr, `\V`) {
		return expr
	}
	var b strings.Builder
	inClass := false
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		switch {
		case c == '\\' && i+1 < len(expr):
			n := expr[i+1]
			i++
			switch {
			case n == 'Q':
				end := strings.Index(expr[i:], `\E`)
				if end == -1 {
					b.WriteString(`\` + expr[i:])
					i = len(expr)
				} else {
					b.WriteString(`\` + expr[i:i+end+2])
					i += end + 1
				}
			case n == 's' && inClass:
				b.WriteString(pcreSpaceRanges)
			case n == 's':
				b.WriteString(`[` + pcreSpaceRanges + `]`)
			case n == 'S' && inClass:
				b.WriteString(pcreNonSpaceRanges)
			case n == 'S':
				b.WriteString(`[^` + pcreSpaceRanges + `]`)
			case n == 'v' && inClass:
				b.WriteString(pcreVSpaceRanges)
			case n == 'v':
				b.WriteString(`[` + pcreVSpaceRanges + `]`)
			case n == 'V' && inClass:
				b.WriteString(pcreNonVSpaceRanges)
			case n == 'V':
				b.WriteString(`[^` + pcreVSpaceRanges + `]`)
			default:
				b.WriteByte('\\')
				b.WriteByte(n)
			}
		case c == '[' && !inClass:
			inClass = true
			b.WriteByte(c)
			if i+1 < len(expr) && expr[i+1] == '^' {
				b.WriteByte('^')
				i++
			}
			if i+1 < len(expr) && expr[i+1] == ']' {
				b.WriteByte(']')
				i++
			}
		case c == '[' && inClass && i+1 < len(expr) && expr[i+1] == ':':
			if end := strings.Index(expr[i:], ":]"); end != -1 {
				b.WriteString(expr[i : i+end+2])
				i += end + 1
			} else {
				b.WriteByte(c)
			}
		case c == ']' && inClass:
			inClass = false
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	out := b.String()
	if _, err := syntax.Parse(expr, syntax.Perl); err == nil {
		if _, err := syntax.Parse(out, syntax.Perl); err != nil {
			return expr
		}
	}
	return out
}

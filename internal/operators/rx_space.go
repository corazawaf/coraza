// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"regexp/syntax"
	"strings"
)

// Go's \s lacks the vertical tab that PCRE's \s has.
const (
	pcreSpaceRanges    = `\x20\t-\r`
	pcreNonSpaceRanges = `\x00-\x08\x0e-\x1f!-\x{10ffff}`
)

// pcreSpaceClasses rewrites \s and \S so that they include the vertical tab. Escaped
// backslashes, \Q...\E and [:name:] are copied as they are. If the result does not
// parse where the input did, the input is returned.
func pcreSpaceClasses(expr string) string {
	if !strings.Contains(expr, `\s`) && !strings.Contains(expr, `\S`) {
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
			// "[:]" is not a class name, as in regexp/syntax.
			if end := strings.Index(expr[i+2:], ":]"); end != -1 {
				end += 2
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

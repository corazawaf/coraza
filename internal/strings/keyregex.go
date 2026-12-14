// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package strings

import (
	"regexp"
	"strconv"
	"strings"
)

// HasByteEscape reports whether a regular expression has a \xNN, \x{N} or octal
// escape with a value from 0x80 to 0xff. An escape above 0xff makes it false.
func HasByteEscape(expr string) bool {
	found := false
	for i := 0; i < len(expr); i++ {
		if expr[i] != '\\' || i+1 >= len(expr) {
			continue
		}
		i++
		var v uint64
		switch c := expr[i]; {
		case c == 'Q':
			end := strings.Index(expr[i:], `\E`)
			if end < 0 {
				return found
			}
			i += end + 1
			continue
		case c == 'x' && i+1 < len(expr) && expr[i+1] == '{':
			end := strings.IndexByte(expr[i:], '}')
			if end < 0 {
				continue
			}
			v, _ = strconv.ParseUint(expr[i+2:i+end], 16, 32)
			i += end
		case c == 'x' && i+2 < len(expr):
			v, _ = strconv.ParseUint(expr[i+1:i+3], 16, 32)
			i += 2
		case c >= '0' && c <= '7':
			n := 1
			for n < 3 && i+n < len(expr) && expr[i+n] >= '0' && expr[i+n] <= '7' {
				n++
			}
			if c != '0' && n == 1 {
				continue
			}
			v, _ = strconv.ParseUint(expr[i:i+n], 8, 32)
			i += n - 1
		default:
			continue
		}
		if v > 0xff {
			return false
		}
		found = found || v >= 0x80
	}
	return found
}

// latin1 returns s with every byte taken as the code point of the same value.
func latin1(s string) string {
	var sb strings.Builder
	sb.Grow(len(s) * 2)
	for i := 0; i < len(s); i++ {
		sb.WriteRune(rune(s[i]))
	}
	return sb.String()
}

// KeyRegexExpr returns the expression to compile for a /regex/ key. When it has a
// byte escape, its literal non-ASCII bytes become code points of the same value.
func KeyRegexExpr(expr string) string {
	if !HasByteEscape(expr) {
		return expr
	}
	return latin1(expr)
}

// MatchKeyRegex matches a collection key. Non-ASCII keys are matched byte by byte
// when the expression has a byte escape, as the @rx byte matcher does.
func MatchKeyRegex(re *regexp.Regexp, key string) bool {
	for i := 0; i < len(key); i++ {
		if key[i] >= 0x80 {
			if HasByteEscape(re.String()) {
				return re.MatchString(latin1(key))
			}
			break
		}
	}
	return re.MatchString(key)
}

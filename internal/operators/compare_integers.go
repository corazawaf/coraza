// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"cmp"
	"math"
	"strings"
)

// compareIntegers compares two integers given as text, read the same way atoi
// reads them (leading blanks and sign, then digits up to the first non-digit),
// and returns -1, 0 or 1. Two numbers beyond the range of an int would both be
// clamped to the same limit by atoi, so when both operands land on the same
// limit their digits decide instead.
func compareIntegers(a, b string) int {
	return compareParsed(atoi(a), integerDigits(a), atoi(b), integerDigits(b))
}

// compareParsed compares two integers already split into their atoi value and
// their integerDigits, and returns -1, 0 or 1. Splitting the parse lets a side
// that does not change across calls, such as a cached operator argument (see
// intArg), skip re-parsing for every comparison.
func compareParsed(x int, da string, y int, db string) int {
	if x != y || (x != math.MaxInt && x != math.MinInt) {
		return cmp.Compare(x, y)
	}
	// Both operands have the same sign here.
	c := cmp.Compare(len(da), len(db))
	if c == 0 {
		c = strings.Compare(da, db)
	}
	if x < 0 {
		return -c
	}
	return c
}

// integerDigits returns the leading run of digits atoi would read from s,
// without blanks, sign or leading zeros.
func integerDigits(s string) string {
	i := 0
	for i < len(s) && (s[i] == ' ' || (s[i] >= '\t' && s[i] <= '\r')) {
		i++
	}
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		i++
	}
	s = strings.TrimLeft(s[i:], "0")
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return s[:i]
		}
	}
	return s
}

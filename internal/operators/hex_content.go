// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import "strings"

// decodeHexContent reads the |hex| content notation shared by @pm,
// @pmFromFile and @strmatch. Between a pair of '|' the text is hex: each two
// digits are one byte, literal spaces between bytes are skipped. A malformed
// hex part (empty, an odd digit, a space inside a byte or a non-hex character)
// leaves the whole text undecoded.
//
// With split, runs of white space outside the bars separate phrases, so no
// phrase is ever empty; otherwise the text is one phrase and its white space
// is kept.
func decodeHexContent(data string, split bool) []string {
	var undecoded []string
	if split {
		undecoded = strings.FieldsFunc(data, isPMSpace)
	} else if data != "" {
		undecoded = []string{data}
	}
	if !strings.Contains(data, "|") {
		return undecoded
	}
	var out []string
	var cur []byte
	inHex, hi, start := false, -1, 0
	for i := 0; i < len(data); i++ {
		c := data[i]
		switch {
		case c == '|':
			if inHex && (hi >= 0 || len(cur) == start) {
				return undecoded
			}
			inHex = !inHex
			start = len(cur)
		case inHex && c == ' ':
			if hi >= 0 {
				return undecoded
			}
		case inHex:
			v := hexVal(c)
			if v < 0 {
				return undecoded
			}
			if hi < 0 {
				hi = v
			} else {
				cur = append(cur, byte(hi<<4|v))
				hi = -1
			}
		case split && isPMSpace(rune(c)):
			if len(cur) > 0 {
				out = append(out, string(cur))
				cur = cur[:0]
			}
		default:
			cur = append(cur, c)
		}
	}
	if inHex {
		return undecoded
	}
	if len(cur) > 0 {
		out = append(out, string(cur))
	}
	return out
}

// decodeHexPhrase decodes the |hex| notation in a single phrase, keeping its
// white space. Malformed notation leaves the phrase as written.
func decodeHexPhrase(s string) string {
	if d := decodeHexContent(s, false); len(d) == 1 {
		return d[0]
	}
	return s
}

// isPMSpace reports whether r separates @pm phrases: any ASCII white space.
func isPMSpace(r rune) bool {
	return r == ' ' || (r >= '\t' && r <= '\r')
}

func hexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.disabled_operators.pm

package operators

import (
	"strings"
	"unicode/utf8"

	ahocorasick "github.com/petar-dambovaliev/aho-corasick"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// Description:
// Performs case-insensitive pattern matching using the Aho-Corasick algorithm for efficient
// multi-pattern searching. Matches keywords separated by white space or patterns provided as arguments.
//
// Arguments:
// Keywords or patterns to match, separated by white space. Supports Snort data syntax like "A|42|C|44|F"
// for hex notation. ASCII letters match case-insensitively; other bytes match as written, and a phrase with
// non-ASCII bytes also matches in its lower-cased form.
//
// Returns:
// true if any of the patterns are found in the input, false otherwise
//
// Example:
// ```seclang
// # Detect known malicious user agents
// SecRule REQUEST_HEADERS:User-Agent "@pm WebZIP WebCopier Webster" "id:170,deny,log"
//
// # Match multiple attack patterns
// SecRule ARGS "@pm <script> javascript: onerror=" "id:171,deny"
// ```
type pm struct {
	matcher ahocorasick.AhoCorasick
	// minLen is the length of the shortest pattern. If the input is shorter
	// than this, no pattern can match and we skip the Aho-Corasick automaton.
	minLen int
}

var _ plugintypes.Operator = (*pm)(nil)

func newPM(options plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	data := options.Arguments

	dict := pmPatterns(pmDict(data))
	builder := ahocorasick.NewAhoCorasickBuilder(ahocorasick.Opts{
		AsciiCaseInsensitive: true,
		MatchOnlyWholeWords:  false,
		MatchKind:            ahocorasick.LeftMostLongestMatch,
		DFA:                  true,
	})

	m, _ := memoizeDo(options.Memoizer, memoizeKey("pm", dict...), func() (any, error) { return builder.Build(dict), nil })
	return &pm{matcher: m.(ahocorasick.AhoCorasick), minLen: minPatternLen(dict)}, nil
}

// isPMSpace reports whether r separates @pm phrases: any ASCII white space.
func isPMSpace(r rune) bool {
	return r == ' ' || (r >= '\t' && r <= '\r')
}

// pmDict splits the argument into phrases, separated by runs of white space
// so no phrase is ever empty. Between a pair of '|' the text is hex: each two
// digits are one byte, literal spaces between bytes are skipped. A malformed
// hex part (empty, an odd digit, a space inside a byte or a non-hex character)
// leaves the whole argument undecoded.
func pmDict(data string) []string {
	plain := strings.FieldsFunc(data, isPMSpace)
	if !strings.Contains(data, "|") {
		return plain
	}
	var out []string
	var cur []byte
	inHex, hi, start := false, -1, 0
	for i := 0; i < len(data); i++ {
		c := data[i]
		switch {
		case c == '|':
			if inHex && (hi >= 0 || len(cur) == start) {
				return plain
			}
			inHex = !inHex
			start = len(cur)
		case inHex && c == ' ':
			if hi >= 0 {
				return plain
			}
		case inHex:
			v := hexVal(c)
			if v < 0 {
				return plain
			}
			if hi < 0 {
				hi = v
			} else {
				cur = append(cur, byte(hi<<4|v))
				hi = -1
			}
		case isPMSpace(rune(c)):
			if len(cur) > 0 {
				out = append(out, string(cur))
				cur = cur[:0]
			}
		default:
			cur = append(cur, c)
		}
	}
	if inHex {
		return plain
	}
	if len(cur) > 0 {
		out = append(out, string(cur))
	}
	return out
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

func (o *pm) Evaluate(tx plugintypes.TransactionState, value string) bool {
	if len(value) < o.minLen {
		return false
	}
	return pmEvaluate(o.matcher, tx, value)
}

// pmPatterns returns each phrase as written, plus its lower-cased form when the
// phrase has a non-ASCII byte (the matcher folds only ASCII letters).
func pmPatterns(phrases []string) []string {
	patterns := make([]string, 0, len(phrases))
	for _, p := range phrases {
		patterns = append(patterns, p)
		// strings.ToLower turns an invalid byte into U+FFFD, a phrase nobody wrote.
		if lower := strings.ToLower(p); lower != p && !isASCII(p) && utf8.ValidString(p) {
			patterns = append(patterns, lower)
		}
	}
	return patterns
}

// minPatternLen returns the length of the shortest pattern.
// If any pattern is empty it returns 0 immediately, disabling short-circuiting:
// an empty pattern matches every input, so no input can be safely skipped.
// If there are no patterns, it returns 0.
func minPatternLen(patterns []string) int {
	min := 0
	for _, p := range patterns {
		if len(p) == 0 {
			return 0
		}
		if min == 0 || len(p) < min {
			min = len(p)
		}
	}
	return min
}

func pmEvaluate(matcher ahocorasick.AhoCorasick, tx plugintypes.TransactionState, value string) bool {
	m := matcher.Iter(value).Next()
	if m == nil {
		return false
	}
	// Only the first phrase is captured, as TX.0. TX.1 to TX.9 belong to @rx groups.
	tx.CaptureField(0, value[m.Start():m.End()])
	return true
}

func init() {
	Register("pm", newPM)
}

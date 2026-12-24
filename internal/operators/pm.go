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

// pmDict splits the argument into phrases, separated by runs of white space
// outside |hex| parts, and decodes the hex parts (see decodeHexContent).
func pmDict(data string) []string {
	return decodeHexContent(data, true)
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

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.rule.no_regex_multiline

package operators

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestRxByteEscapes(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		input   string
		want    bool
	}{
		{"hex bytes of a valid sequence", `\xe2\x80\xa8`, "a\xe2\x80\xa8b", true},
		{"hex bytes, other input", `\xe2\x80\xa8`, "abc", false},
		{"octal bytes of a valid sequence", `\342\200\250`, "a\xe2\x80\xa8b", true},
		{"octal bytes, other input", `\342\200\250`, "abc", false},
		{"braced hex bytes", `\x{e2}\x{80}\x{a8}`, "a\xe2\x80\xa8b", true},
		{"octal single high byte", `\377`, "a\xffb", true},
		{"octal ascii", `\101`, "xAx", true},
		{"hex code point stays a code point", `\x{00e9}`, "café", true},
		{"plain pattern", `abc`, "xabcx", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			op, err := newRX(plugintypes.OperatorOptions{Arguments: tc.pattern})
			if err != nil {
				t.Fatal(err)
			}
			tx := corazawaf.NewWAF().NewTransaction()
			if got := op.Evaluate(tx, tc.input); got != tc.want {
				t.Errorf("%q on %q: got %v, want %v", tc.pattern, tc.input, got, tc.want)
			}
		})
	}
}

func TestMatchesArbitraryBytesOctal(t *testing.T) {
	tests := []struct {
		expr string
		want bool
	}{
		{`\342\200\250`, true},
		{`\377`, true},
		{`\101`, false},
		{`\0`, false},
		{`\x{00e9}`, false},
		{`\x{1F600}`, false},
	}
	for _, tc := range tests {
		if got := matchesArbitraryBytes(tc.expr); got != tc.want {
			t.Errorf("matchesArbitraryBytes(%q) = %v, want %v", tc.expr, got, tc.want)
		}
	}
}

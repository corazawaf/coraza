// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package strings

import (
	"regexp"
	"testing"
)

func TestHasByteEscape(t *testing.T) {
	tests := []struct {
		expr string
		want bool
	}{
		{`[\x80-\xff]`, true},
		{`\x{e9}`, true},
		{`\351`, true},
		{`\x7f`, false},
		{`abc`, false},
		{`\\x80`, false},
		{`\Q\x80\E`, false},
		{`\Q\x80\E\xff`, true},
		{`[^a-z\x{c0}-\x{24f}]`, false},
		{`\x80\x{100}`, false},
		{`\400`, false},
		{`\1`, false},
		{`\x8`, false},
		{`\x{80`, false},
	}
	for _, tc := range tests {
		if got := HasByteEscape(tc.expr); got != tc.want {
			t.Errorf("HasByteEscape(%q) = %v, want %v", tc.expr, got, tc.want)
		}
	}
}

func TestMatchKeyRegex(t *testing.T) {
	tests := []struct {
		expr, key string
		want      bool
	}{
		{`[\x80-\xff]`, "имя", true},
		{`^[^\x80-\xff]+$`, "имя", false},
		{`^[^\x80-\xff]+$`, "name", true},
		{`^\xd0\xb8\xd0\xbc\xd1\x8f$`, "имя", true},
		{`^\xe8\xec\xff$`, "имя", false},
		{`^pr\xe9nom$`, "prénom", false},
		{`[^a-z\x{c0}-\x{24f}]`, "ł", false},
		{`[^a-z\x{c0}-\x{24f}]`, "имя", true},
		{`^имя$`, "имя", true},
	}
	for _, tc := range tests {
		re := regexp.MustCompile(KeyRegexExpr(tc.expr))
		if got := MatchKeyRegex(re, tc.key); got != tc.want {
			t.Errorf("MatchKeyRegex(%q, %q) = %v, want %v", tc.expr, tc.key, got, tc.want)
		}
	}
}

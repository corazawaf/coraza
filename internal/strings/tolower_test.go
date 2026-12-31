// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package strings

import "testing"

func TestToLower(t *testing.T) {
	tests := []struct{ in, want string }{
		{"ARGS", "args"},
		{"args", "args"},
		{"RULE:id", "rule:id"},
		{"User-Agent", "user-agent"},
		{"content-type", "content-type"},
		{"\xc9\xe9", "\xc9\xe9"},
		{"\xeb\xee\xe3\xe8\xed", "\xeb\xee\xe3\xe8\xed"},
		{"Caf\xe9", "caf\xe9"},
		{"\xffABC", "\xffabc"},
		{"AbC\xffDeF", "abc\xffdef"},
		{"É", "é"},
		{"CAFÉ", "café"},
		{"cafÉ", "café"},
		{"", ""},
	}
	for _, tc := range tests {
		if got := ToLower(tc.in); got != tc.want {
			t.Errorf("ToLower(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	if ToLower("\xeb\xee\xe3\xe8\xed") == ToLower("\xf2\xe5\xea\xf1\xf2") {
		t.Error("different undecodable names must not fold to the same key")
	}
}

func BenchmarkToLower(b *testing.B) {
	cases := []struct {
		name string
		in   string
	}{
		{"lowercase_ascii", "content-type"},
		{"mixed_ascii", "RULE:severity"},
		{"valid_utf8", "Caf\u00c9"},
		{"invalid_utf8_lower", "\xeb\xee\xe3\xe8\xed"},
		{"invalid_utf8_mixed", "Caf\xe9"},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_ = ToLower(tc.in)
			}
		})
	}
}

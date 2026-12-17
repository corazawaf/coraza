// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package strings

import "testing"

func TestToLower(t *testing.T) {
	tests := []struct{ in, want string }{
		{"ARGS", "args"},
		{"\xc9\xe9", "\xc9\xe9"},
		{"\xeb\xee\xe3\xe8\xed", "\xeb\xee\xe3\xe8\xed"},
		{"Caf\xe9", "caf\xe9"},
		{"É", "é"},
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

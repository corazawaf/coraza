// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import "testing"

func TestNormalisePathWinBlankEnds(t *testing.T) {
	tests := []struct{ in, want string }{
		{" /tmp/x", "/tmp/x"},
		{`  \tmp\x`, "/tmp/x"},
		{"/app/WEB-INF/ ", "/app/WEB-INF/"},
		{"/ ", "/"},
		{" /", "/"},
		{" / ", "/"},
		{"a/ ", "a/"},
		{" ", ""},
		{`C:\ \file.txt`, "C:/file.txt"},
		{"a/ /b", "a/b"},
		{"/tmp/x", "/tmp/x"},
	}
	for _, tc := range tests {
		got, _, err := normalisePathWin(tc.in)
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Errorf("normalisePathWin(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

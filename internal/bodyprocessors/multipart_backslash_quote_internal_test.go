// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import "testing"

func TestHasBackslashBeforeClosingQuote(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"no quotes", `form-data; name=a`, false},
		{"plain quoted", `form-data; name="a"`, false},
		{"escaped quote", `form-data; filename="a\"b"`, false},
		{"escaped backslash then escaped quote", `form-data; filename="a\\\"b.txt"`, false},
		{"escaped backslash closes the string", `form-data; name="c"; x="\\"; filename="a.txt"`, true},
		{"value ends in escaped backslash", `form-data; filename="a\\"`, true},
		{"backslash outside quotes", `form-data; a=b\; c="d"`, false},
		{"empty", ``, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasBackslashBeforeClosingQuote(tc.in); got != tc.want {
				t.Errorf("hasBackslashBeforeClosingQuote(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

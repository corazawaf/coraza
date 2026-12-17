// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"mime"
	"testing"
)

func TestSubstringBoundary(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
		same bool // the value equals the one mime.ParseMediaType returns
	}{
		{"plain", "multipart/form-data; boundary=B", "B", true},
		{"quoted", `multipart/form-data; boundary="B"`, "B", true},
		{"upper case name", "multipart/form-data; BOUNDARY=B", "B", true},
		{"charset first", "multipart/form-data; charset=utf-8; boundary=B", "B", true},
		{"charset after", "multipart/form-data; boundary=B; charset=utf-8", "B", true},
		{"browser value", "multipart/form-data; boundary=----WebKitFormBoundaryAbC123; charset=UTF-8", "----WebKitFormBoundaryAbC123", true},
		{"boundary inside another parameter", `multipart/form-data; type="boundary=A"; boundary=B`, `A"`, false},
		{"mixed case name first", `multipart/form-data; Boundary=B; type="boundary=A"`, `A"`, false},
		{"quote swallows the real parameter", `multipart/form-data; type="; boundary=A"; boundary=B`, `A"`, false},
		{"name prefix", "multipart/form-data; xboundary=A; boundary=B", "A", false},
		{"space before the next parameter", "multipart/form-data; boundary=B ; charset=utf-8", "B", true},
		{"space after equals", "multipart/form-data; boundary= B", " B", false},
		{"extended form wins", "multipart/form-data; boundary=A; boundary*=utf-8''B", "A", false},
		{"extended form only", "multipart/form-data; boundary*=utf-8''B", "utf-8''B", false},
		{"no boundary", "multipart/form-data", "", true},
		{"no equals", "multipart/form-data; boundary", "", true},
		{"unclosed quote", `multipart/form-data; boundary="B`, "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := substringBoundary(tc.in)
			if got != tc.want {
				t.Fatalf("substringBoundary(%q) = %q, want %q", tc.in, got, tc.want)
			}
			// Where mime.ParseMediaType fails, there is no RFC value to compare.
			_, params, err := mime.ParseMediaType(tc.in)
			if err != nil {
				return
			}
			if (got == params["boundary"]) != tc.same {
				t.Fatalf("substringBoundary(%q) = %q, ParseMediaType boundary = %q, same = %v", tc.in, got, params["boundary"], tc.same)
			}
		})
	}
}

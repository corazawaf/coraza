// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package url

import "testing"

func TestPHPName(t *testing.T) {
	tests := []struct{ in, want string }{
		{"user_id", "user_id"},
		{"user.id", "user_id"},
		{"user id", "user_id"},
		{"  user.id", "user_id"},
		{"user[id", "user_id"},
		{"user[id]", "user[id]"},
		{"a.b[c.d]", "a_b[c.d]"},
		{"[id]", ""},
		{"id\x00x", "id"},
		{"", ""},
	}
	for _, tc := range tests {
		if got := PHPName(tc.in); got != tc.want {
			t.Errorf("PHPName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import "testing"

func TestUnquoteIfQuotedKeepsOtherBackslashes(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{`"-\.htaccess"`, `-\.htaccess`},
		{`"..\..\a.html"`, `..\..\a.html`},
		{`"a\\b"`, `a\b`},
		{`"a\"b"`, `a"b`},
		{`"a\"`, `a\`},
	}
	for _, tc := range tests {
		got, ok := unquoteIfQuoted(tc.input)
		if !ok || got != tc.want {
			t.Errorf("unquoteIfQuoted(%q) = %q, %v, want %q, true", tc.input, got, ok, tc.want)
		}
	}
}

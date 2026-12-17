// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import "testing"

func TestRemoveCommentsOwnTerminator(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		changed bool
	}{
		{"c-style comment holding -->", "1 UNION/*-->*/SELECT p", "1 UNIONSELECT p", true},
		{"c-style comment holding --> and #", "a/*-->x#*/b", "ab", true},
		{"html comment holding */", "a<!--*/-->b", "ab", true},
		{"html comment holding */ and #", "a<!--x*/#-->b", "ab", true},
		{"c-style comment holding -- and >", "a/*-- >*/b", "ab", true},
		{"unterminated c-style holding -->", "a/*-->b", "a ", true},
		{"unterminated html holding */", "a<!--*/b", "a ", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ch, err := removeComments(tc.input)
			if err != nil || got != tc.want || ch != tc.changed {
				t.Errorf("%q: got %q %v, want %q %v", tc.input, got, ch, tc.want, tc.changed)
			}
		})
	}
}

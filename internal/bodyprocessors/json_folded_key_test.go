// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import "testing"

func TestReadJSONFoldedKey(t *testing.T) {
	tests := []struct {
		name  string
		json  string
		limit int
		want  map[string]int // key -> number of values
		trunc bool
	}{
		{"long s", `{"iſ_admin": true}`, 0, map[string]int{"json.iſ_admin": 1, "json.is_admin": 1}, false},
		{"kelvin sign", `{"toKen": 1}`, 0, map[string]int{"json.toKen": 1, "json.token": 1}, false},
		{"array length", `{"ſ": [1, 2]}`, 0, map[string]int{
			"json.ſ.0": 1, "json.s.0": 1, "json.ſ.1": 1, "json.s.1": 1, "json.ſ": 1, "json.s": 1,
		}, false},
		{"ascii only", `{"is_admin": true}`, 0, map[string]int{"json.is_admin": 1}, false},
		{"other non-ascii", `{"ς": 1}`, 0, map[string]int{"json.ς": 1}, false},
		{"copies count toward the limit", `{"ſ": 1, "b": 2}`, 2, map[string]int{"json.ſ": 1, "json.s": 1}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, trunc, err := readJSON(tc.json, maxRecursion, tc.limit)
			if err != nil {
				t.Fatal(err)
			}
			if trunc != tc.trunc {
				t.Errorf("truncated = %v, want %v", trunc, tc.trunc)
			}
			if len(got) != len(tc.want) {
				t.Errorf("got keys %v, want %v", mapKeys(got), tc.want)
			}
			for k, n := range tc.want {
				if len(got[k]) != n {
					t.Errorf("key %q has %d values, want %d", k, len(got[k]), n)
				}
			}
		})
	}
}

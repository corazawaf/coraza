// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"reflect"
	"testing"
)

// An apostrophe that does not start a value is plain text and must not hide later actions.
func TestParseActionsApostrophe(t *testing.T) {
	for _, tc := range []struct {
		name, actions string
		keys          []string
		vals          []string
	}{
		{"unquoted tag", `id:1,phase:2,tag:O'Reilly,deny,status:403`,
			[]string{"id", "phase", "tag", "deny", "status"}, []string{"1", "2", "O'Reilly", "", "403"}},
		{"two unquoted tags", `id:1,tag:O'Reilly,deny,status:403,tag:O'Brien`,
			[]string{"id", "tag", "deny", "status", "tag"}, []string{"1", "O'Reilly", "", "403", "O'Brien"}},
		{"unquoted msg", `id:1,msg:Don't,deny`,
			[]string{"id", "msg", "deny"}, []string{"1", "Don't", ""}},
		{"stray quote inside quoted value", `id:1,msg:'the user's input',deny,status:403`,
			[]string{"id", "msg", "deny", "status"}, []string{"1", "the user's input", "", "403"}},
		{"quoted value keeps its comma", `id:1,msg:'a, b',deny`,
			[]string{"id", "msg", "deny"}, []string{"1", "a, b", ""}},
		{"space before opening quote", `id:1,msg: 'a, b',deny`,
			[]string{"id", "msg", "deny"}, []string{"1", "a, b", ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseActions(nil, tc.actions)
			if err != nil {
				t.Fatal(err)
			}
			var keys, vals []string
			for _, a := range got {
				keys = append(keys, a.Key)
				vals = append(vals, a.Value)
			}
			if !reflect.DeepEqual(keys, tc.keys) || !reflect.DeepEqual(vals, tc.vals) {
				t.Errorf("got keys %q values %q, want %q %q", keys, vals, tc.keys, tc.vals)
			}
		})
	}
}

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"reflect"
	"testing"
)

// A backslash at the end of a value must not hide the actions after it.
func TestParseActionsTrailingBackslash(t *testing.T) {
	for _, tc := range []struct {
		name, actions string
		keys          []string
		vals          []string
	}{
		{"escaped backslash closes the quote", `id:1,msg:'C:\\',deny,status:403`,
			[]string{"id", "msg", "deny", "status"}, []string{"1", `C:\\`, "", "403"}},
		{"four backslashes", `id:1,msg:'UNC \\\\',tag:'x',deny`,
			[]string{"id", "msg", "tag", "deny"}, []string{"1", `UNC \\\\`, "x", ""}},
		// appendRuleAction resolves the escaped quote on top, so the value keeps no backslash for it.
		{"escaped quote stays inside", `id:1,msg:'it\'s',deny`,
			[]string{"id", "msg", "deny"}, []string{"1", `it's`, ""}},
		{"escaped quote then escaped backslash", `id:1,msg:'it\'s C:\\',deny`,
			[]string{"id", "msg", "deny"}, []string{"1", `it's C:\\`, ""}},
		{"unquoted value ending in backslashes", `id:1,setvar:tx.d=C:\\,deny,status:403`,
			[]string{"id", "setvar", "deny", "status"}, []string{"1", `tx.d=C:\\`, "", "403"}},
		{"plain", `id:1,msg:'abc',deny`,
			[]string{"id", "msg", "deny"}, []string{"1", "abc", ""}},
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

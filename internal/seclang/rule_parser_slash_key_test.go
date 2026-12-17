// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.rule.multiphase_evaluation

package seclang

import (
	"reflect"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestVariableKeyWithSlashKeepsTargets(t *testing.T) {
	tests := []struct {
		vars string
		want int
	}{
		{"ARGS:redirect/url", 1},
		{"REQUEST_COOKIES:a/b|ARGS:x", 2},
		{"ARGS_NAMES|ARGS:a/b|REQUEST_COOKIES", 3},
		{"ARGS|!ARGS:foo/bar|REQUEST_HEADERS:User-Agent", 2},
		{"ARGS:'a/b'", 1},
		{`ARGS:/^a\/b$/|ARGS:x`, 2},
		// a key that starts with a slash and has no closing slash after it is literal (#1880);
		// 0 means the list does not load
		{"ARGS:/abc|ARGS:zzz", 2},
		{"ARGS:/abc|REQUEST_URI", 2},
		{"TX:/^a/|ARGS:/abc|ARGS:x", 3},
		{"ARGS:'/abc'|ARGS:x", 2},
		{`ARGS:/a|ARGS:b\/`, 2},
		{"ARGS:/a|b", 0},
		{"REQUEST_URI:/abc", 0},
		// a closing slash keeps the regex
		{"ARGS:/a|b/", 1},
		{`ARGS:/\d|b\\/`, 1},
	}
	for _, tt := range tests {
		t.Run(tt.vars, func(t *testing.T) {
			rp := RuleParser{rule: corazawaf.NewRule()}
			err := rp.ParseVariables(tt.vars)
			if tt.want == 0 {
				if err == nil {
					t.Fatal("want an error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got := reflect.ValueOf(rp.rule).Elem().FieldByName("variables").Len()
			if got != tt.want {
				t.Errorf("got %d targets, want %d", got, tt.want)
			}
		})
	}
}

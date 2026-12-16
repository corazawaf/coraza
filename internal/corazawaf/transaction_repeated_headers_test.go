// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"reflect"
	"regexp"
	"testing"

	"github.com/corazawaf/coraza/v3/types/variables"
)

func TestRepeatedRequestHeaderLinesAreAlsoInspectedJoined(t *testing.T) {
	tests := map[string]struct {
		lines  [][2]string
		params ruleVariableParams
		want   []string
	}{
		"one line": {
			lines:  [][2]string{{"Referer", "a /*"}},
			params: ruleVariableParams{Variable: variables.RequestHeaders, KeyStr: "referer"},
			want:   []string{"a /*"},
		},
		"two lines": {
			lines:  [][2]string{{"Referer", "a /*"}, {"Referer", "*/ b"}},
			params: ruleVariableParams{Variable: variables.RequestHeaders, KeyStr: "referer"},
			want:   []string{"a /*", "*/ b", "a /*, */ b"},
		},
		"key regex": {
			lines:  [][2]string{{"Referer", "a /*"}, {"Referer", "*/ b"}},
			params: ruleVariableParams{Variable: variables.RequestHeaders, KeyRx: regexp.MustCompile("^ref")},
			want:   []string{"a /*", "*/ b", "a /*, */ b"},
		},
		"count stays the lines received": {
			lines:  [][2]string{{"Referer", "a /*"}, {"Referer", "*/ b"}},
			params: ruleVariableParams{Variable: variables.RequestHeaders, KeyStr: "referer", Count: true},
			want:   []string{"2"},
		},
		"exception removes joined value too": {
			lines: [][2]string{{"Referer", "a /*"}, {"Referer", "*/ b"}},
			params: ruleVariableParams{
				Variable:   variables.RequestHeaders,
				KeyStr:     "referer",
				Exceptions: []ruleVariableException{{KeyStr: "referer"}},
			},
			want: []string{},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			tx := NewWAF().NewTransaction()
			for _, l := range tc.lines {
				tx.AddRequestHeader(l[0], l[1])
			}
			tx.ProcessRequestHeaders()
			got := []string{}
			for _, m := range tx.GetField(tc.params) {
				got = append(got, m.Value())
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.disabled_operators.restpath

package operators

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
	"github.com/corazawaf/coraza/v3/types/variables"
)

func TestRestPathEvaluateVariable(t *testing.T) {
	tests := []struct {
		name     string
		template string
		variable variables.RuleVariable
		value    string
		match    bool
		want     string
	}{
		{"filename keeps ?", "/users/{id}", variables.RequestFilename, "/users/1?x", true, "1?x"},
		{"filename keeps ? before a literal", "/users/{id}/posts", variables.RequestFilename, "/users/1?x/posts", true, "1?x"},
		{"uri ends at ?", "/users/{id}", variables.RequestURI, "/users/1?x=2", true, "1"},
		// Not the decoded target (as after a transformation): already decoded, not decoded again.
		{"transformed uri is not decoded again", "/users/{id}", variables.RequestURI, "/users/%41", true, "%41"},
		{"raw target with a scheme and no authority", "/users/{id}", variables.RequestURIRaw, "http:/users/1", true, "1"},
		{"no variable ends at ?", "/users/{id}", variables.RequestBasename, "/users/1?x", true, "1"},
		{"filename still splits at /", "/users/{id}", variables.RequestFilename, "/users/1/x", true, "1"},
		{"filename mismatch", "/users/{id}", variables.RequestFilename, "/other/1", false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tx := corazawaf.NewWAF().NewTransaction()
			op, err := newRESTPath(plugintypes.OperatorOptions{Arguments: tc.template})
			if err != nil {
				t.Fatal(err)
			}
			vo, ok := op.(interface {
				EvaluateVariable(plugintypes.TransactionState, variables.RuleVariable, string) bool
			})
			if !ok {
				t.Fatal("restpath does not take the variable")
			}
			if got := vo.EvaluateVariable(tx, tc.variable, tc.value); got != tc.match {
				t.Fatalf("match = %v, want %v", got, tc.match)
			}
			if tc.match {
				if got := tx.Variables().ArgsPath().Get("id")[0]; got != tc.want {
					t.Errorf("id = %q, want %q", got, tc.want)
				}
			}
		})
	}
}

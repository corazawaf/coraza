// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestRxExpandsMacros(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		tx      string
		value   string
		want    bool
	}{
		{"macro list matches a member", "%{tx.agents}", "sqlmap|nikto", "sqlmap/1.8", true},
		{"macro list does not match others", "%{tx.agents}", "sqlmap|nikto", "curl/8", false},
		{"macro text itself no longer matches", "%{tx.agents}", "sqlmap|nikto", "%{tx.agents}", false},
		{"macro inside a longer pattern", "^ua:%{tx.agents}$", "nikto", "ua:nikto", true},
		{"anchored macro rejects a longer value", "^%{tx.agents}$", "nikto", "nikto2", false},
		{"invalid expanded pattern is no match", "%{tx.agents}", "(", "(", false},
		{"no macro is unchanged", "sqlmap|nikto", "x", "nikto", true},
		{"quantifier braces are not a macro", "a%{2}", "x", "a%%", true},
	}
	if _, err := newRX(plugintypes.OperatorOptions{Arguments: "(%{"}); err == nil {
		t.Error("invalid expression without a variable loaded")
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			op, err := newRX(plugintypes.OperatorOptions{Arguments: tt.pattern})
			if err != nil {
				t.Fatal(err)
			}
			tx := corazawaf.NewWAF().NewTransaction()
			tx.Variables().TX().Set("agents", []string{tt.tx})
			if got := op.Evaluate(tx, tt.value); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRxMacroFollowsVariable(t *testing.T) {
	op, err := newRX(plugintypes.OperatorOptions{Arguments: "^%{tx.v}$"})
	if err != nil {
		t.Fatal(err)
	}
	tx := corazawaf.NewWAF().NewTransaction()
	for _, v := range []string{"a", "b", "a", "c"} {
		tx.Variables().TX().Set("v", []string{v})
		if !op.Evaluate(tx, v) || op.Evaluate(tx, v+"x") {
			t.Errorf("value %q not followed", v)
		}
	}
}

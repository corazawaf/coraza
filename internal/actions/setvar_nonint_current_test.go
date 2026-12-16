// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package actions

import (
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestSetvarIncrementOnNonIntegerCurrentValue(t *testing.T) {
	tests := []struct {
		name    string
		current string
		op      string
		want    string
	}{
		{"decimal plus", "0.1", "+5", "5"},
		{"decimal minus", "0.1", "-5", "-5"},
		{"text plus", "abc", "+2", "2"},
		{"integer still adds", "3", "+5", "8"},
		{"integer still subtracts", "3", "-5", "-2"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			waf := corazawaf.NewWAF()
			tx := waf.NewTransaction()
			set := setvar()
			if err := set.Init(&md{}, "TX.risk="+tc.current); err != nil {
				t.Fatal(err)
			}
			set.Evaluate(&md{}, tx)
			inc := setvar()
			if err := inc.Init(&md{}, "TX.risk="+tc.op); err != nil {
				t.Fatal(err)
			}
			inc.Evaluate(&md{}, tx)
			if got := tx.Variables().TX().Get("risk")[0]; got != tc.want {
				t.Fatalf("risk after %q %s = %q, want %q", tc.current, tc.op, got, tc.want)
			}
		})
	}
}

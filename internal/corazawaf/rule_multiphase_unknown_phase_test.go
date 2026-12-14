// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"testing"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// Variables that rules fill in any phase have no inferred phase.
func TestRuleFilledVariablesHaveNoInferredPhase(t *testing.T) {
	for _, v := range []variables.RuleVariable{variables.ArgsPath, variables.Geo, variables.Env, variables.TX} {
		if p := minPhase(v); p != types.PhaseUnknown {
			t.Errorf("%s: expected no inferred phase, got %d", v.Name(), p)
		}
	}
}

func TestRuleFilledVariablesAreReadInTheDefinedPhase(t *testing.T) {
	for _, v := range []variables.RuleVariable{variables.ArgsPath, variables.Geo, variables.Env} {
		rule := NewRule() // phase 2
		if err := rule.AddVariable(v, "x", false); err != nil {
			t.Fatal(err)
		}
		if multiphaseSkipVariable(&Transaction{}, rule, v, types.PhaseRequestBody, false) {
			t.Errorf("%s skipped in the phase the rule is defined for", v.Name())
		}
		if !multiphaseSkipVariable(&Transaction{}, rule, v, types.PhaseRequestHeaders, false) {
			t.Errorf("%s read before the phase the rule is defined for", v.Name())
		}
	}
}

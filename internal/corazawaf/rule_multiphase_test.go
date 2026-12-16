// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build coraza.rule.multiphase_evaluation

package corazawaf

import (
	"testing"

	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

func TestARGSSplit(t *testing.T) {
	rule := NewRule()
	key := "something"
	if err := rule.AddVariable(variables.Args, key, false); err != nil {
		t.Error(err)
	}
	if len(rule.variables) != 3 {
		t.Fatalf("Expected 3 variables, got %d", len(rule.variables))
	}
	if rule.variables[0].Variable != variables.ArgsGet &&
		rule.variables[1].Variable != variables.ArgsPost {
		t.Errorf("Expected variables ArgsGet and ArgsPost")
	}
	if rule.variables[2].Variable != variables.ArgsPath {
		t.Errorf("Expected variable ArgsPath")
	}
	if rule.variables[0].KeyStr != key && rule.variables[1].KeyStr != key {
		t.Errorf("Expected keys equal to %s, got: %s and %s", key, rule.variables[0].KeyStr, rule.variables[1].KeyStr)
	}
}

func TestARGS_NAMESSplit(t *testing.T) {
	rule := NewRule()
	key := "name"
	if err := rule.AddVariable(variables.ArgsNames, key, false); err != nil {
		t.Error(err)
	}
	if len(rule.variables) != 2 {
		t.Fatalf("Expected 2 variables, got %d", len(rule.variables))
	}
	if rule.variables[0].Variable != variables.ArgsGetNames &&
		rule.variables[1].Variable != variables.ArgsPostNames {
		t.Errorf("Expected ArgsGetNames and ArgsPostNames variables")
	}
	if rule.variables[0].KeyStr != key && rule.variables[1].KeyStr != key {
		t.Errorf("Expected keys equal to %s, got: %s and %s", key, rule.variables[0].KeyStr, rule.variables[1].KeyStr)
	}
}

func TestRuleNegativeVariablesMulti(t *testing.T) {
	rule := NewRule()
	if err := rule.AddVariable(variables.Args, "", false); err != nil {
		t.Error(err)
	}
	// [0] ArgsGet
	// [1] ArgsPost
	if rule.variables[0].Variable != variables.ArgsGet && rule.variables[1].Variable != variables.ArgsPost {
		t.Error("Variable ARGS has not been properly added and splitted into ArgsPost ArgsGet")
	}
	if rule.variables[0].KeyRx != nil && rule.variables[1].KeyRx != nil {
		t.Error("invalid key type for variables")
	}

	if err := rule.AddVariableNegation(variables.Args, "test"); err != nil {
		t.Error(err)
	}

	if len(rule.variables[0].Exceptions) != 1 || rule.variables[0].Exceptions[0].KeyStr != "test" {
		t.Errorf("got %d exceptions, expected 1", len(rule.variables[0].Exceptions))
	}

	if len(rule.variables[1].Exceptions) != 1 || rule.variables[1].Exceptions[0].KeyStr != "test" {
		t.Errorf("got %d exceptions, expected 1", len(rule.variables[0].Exceptions))
	}

	if err := rule.AddVariable(variables.Args, "/test.*/", false); err != nil {
		t.Error(err)
	}
	// [0] ArgsGet name (1 exception)
	// [1] ArgsPost name (1 exception)
	// [2] ArgsPath name (1 exception)
	// [3] ArgsGet regex
	// [4] ArgsPost regex
	// [5] ArgsPath regex
	if len(rule.variables[2].Exceptions) != 1 || rule.variables[2].Exceptions[0].KeyStr != "test" {
		t.Errorf("got %d exceptions on ArgsPath, expected 1", len(rule.variables[2].Exceptions))
	}
	for _, i := range []int{3, 4, 5} {
		if rule.variables[i].KeyRx == nil || rule.variables[i].KeyRx.String() != "(?s)test.*" {
			t.Error("variable regex cannot be nil")
		}
	}

	// [0] ArgsGet name (2 exceptions)
	// [1] ArgsPost name (2 exceptions)
	// [2] ArgsPath name (2 exceptions)
	// [3] ArgsGet regex (1 exception)
	// [4] ArgsPost regex (1 exception)
	// [5] ArgsPath regex (1 exception)
	if err := rule.AddVariableNegation(variables.Args, "test2"); err != nil {
		t.Error(err)
	}

	if len(rule.variables[0].Exceptions) != 2 || rule.variables[0].Exceptions[1].KeyStr != "test2" {
		t.Errorf("got %d exceptions, expected 2", len(rule.variables[0].Exceptions))
	}

	if len(rule.variables[1].Exceptions) != 2 || rule.variables[1].Exceptions[1].KeyStr != "test2" {
		t.Errorf("got %d exceptions, expected 2", len(rule.variables[0].Exceptions))
	}

	if len(rule.variables[2].Exceptions) != 2 || rule.variables[2].Exceptions[1].KeyStr != "test2" {
		t.Errorf("got %d exceptions, expected 2", len(rule.variables[2].Exceptions))
	}

	for _, i := range []int{3, 4, 5} {
		if len(rule.variables[i].Exceptions) != 1 || rule.variables[i].Exceptions[0].KeyStr != "test2" {
			t.Errorf("got %d exceptions on variable %d, expected 1", len(rule.variables[i].Exceptions), i)
		}
	}

}

// Not a profile: it asserts on rule-internal state; the shared-rule write it guards against was a data race.
func TestChainMinPhaseNotWrittenOnEvaluate(t *testing.T) {
	r := NewRule()
	r.ID_ = 1
	r.LogID_ = "1"
	r.operator = nil
	r.HasChain = true
	chainedRule := NewRule()
	chainedRule.ParentID_ = 1
	chainedRule.LogID_ = "1"
	// A real chain link with a variable always has an operator (SecAction accepts no VARIABLES);
	// a nil operator here would make ComputeChainMinPhase treat it as a SecAction link and wait
	// for the rule's own phase instead of the variable's.
	chainedRule.operator = &ruleOperatorParams{}
	if err := chainedRule.AddVariable(variables.RequestHeaders, "", false); err != nil {
		t.Fatal(err)
	}
	r.Chain = chainedRule
	tx := NewWAF().NewTransaction()

	var matchedValues multiphaseMatches
	r.doEvaluate(debuglog.Noop(), types.PhaseRequestHeaders, tx, &matchedValues, 0, tx.transformationCache)
	if r.chainMinPhase != types.PhaseUnknown {
		t.Fatalf("doEvaluate mutated the shared rule: chainMinPhase = %d", r.chainMinPhase)
	}

	r.ComputeChainMinPhase()
	if r.chainMinPhase != types.PhaseRequestHeaders {
		t.Errorf("ComputeChainMinPhase: got %d, want %d", r.chainMinPhase, types.PhaseRequestHeaders)
	}
}

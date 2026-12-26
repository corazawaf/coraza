// Copyright 2024 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental/plugins/macro"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazarules"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

func TestMatchEvaluate(t *testing.T) {
	r := NewRule()
	r.Msg, _ = macro.NewMacro("Message")
	r.LogData, _ = macro.NewMacro("Data Message")
	r.ID_ = 1
	r.LogID_ = "1"
	if err := r.AddVariable(variables.ArgsGet, "", false); err != nil {
		t.Error(err)
	}
	dummyEqOp := &dummyEqOperator{}
	r.SetOperator(dummyEqOp, "@eq", "0")
	action := &dummyDenyAction{}
	_ = r.AddAction("dummyDeny", action)
	tx := NewWAF().NewTransaction()
	tx.AddGetRequestArgument("test", "0")

	var matchedValues multiphaseMatches
	matchdata := r.doEvaluate(debuglog.Noop(), types.PhaseRequestHeaders, tx, &matchedValues, 0, tx.transformationCache)
	if len(matchdata) != 1 {
		t.Errorf("Expected 1 matchdata from a SecActions rule, got %d", len(matchdata))
	}
	if tx.interruption == nil {
		t.Errorf("Expected interruption triggered")
	}
}

func TestNoMatchEvaluate(t *testing.T) {
	r := NewRule()
	r.ID_ = 1
	r.LogID_ = "1"
	if err := r.AddVariable(variables.ArgsGet, "", false); err != nil {
		t.Error(err)
	}
	dummyEqOp := &dummyEqOperator{}
	r.SetOperator(dummyEqOp, "@eq", "1")
	action := &dummyDenyAction{}
	_ = r.AddAction("dummyDeny", action)
	tx := NewWAF().NewTransaction()
	tx.AddGetRequestArgument("test", "999")

	var matchedValues multiphaseMatches
	matchdata := r.doEvaluate(debuglog.Noop(), types.PhaseRequestHeaders, tx, &matchedValues, 0, tx.transformationCache)
	if len(matchdata) != 0 {
		t.Errorf("Expected 0 matchdata from a SecActions rule, got %d", len(matchdata))
	}
	if tx.interruption != nil {
		t.Errorf("Unexpected interruption triggered")
	}
}

func TestNoMatchEvaluateBecauseOfException(t *testing.T) {
	testCases := []struct {
		name     string
		variable variables.RuleVariable
	}{
		{
			name:     "Test ArgsGet target exception",
			variable: variables.ArgsGet,
		},
		{
			name:     "Test Args target exception",
			variable: variables.Args,
		},
		{
			name:     "Test ArgsNames target exception",
			variable: variables.ArgsNames,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := NewRule()
			r.Msg, _ = macro.NewMacro("Message")
			r.LogData, _ = macro.NewMacro("Data Message")
			r.ID_ = 1
			r.LogID_ = "1"
			if err := r.AddVariable(tc.variable, "", false); err != nil {
				t.Error(err)
			}
			dummyEqOp := &dummyEqOperator{}
			r.SetOperator(dummyEqOp, "@eq", "0")
			action := &dummyDenyAction{}
			_ = r.AddAction("dummyDeny", action)
			tx := NewWAF().NewTransaction()
			tx.AddGetRequestArgument("test", "0")
			tx.RemoveRuleTargetByID(1, tc.variable, "test", nil)
			var matchedValues multiphaseMatches
			matchdata := r.doEvaluate(debuglog.Noop(), types.PhaseRequestHeaders, tx, &matchedValues, 0, tx.transformationCache)
			if len(matchdata) != 0 {
				t.Errorf("Expected 0 matchdata, got %d", len(matchdata))
			}
			if tx.interruption != nil {
				t.Errorf("Expected interruption not triggered because of RemoveRuleTargetByID")
			}
		})
	}
}

func TestNoMatchEvaluateBecauseOfWholeCollectionException(t *testing.T) {
	testCases := []struct {
		name     string
		variable variables.RuleVariable
	}{
		{
			name:     "Test ArgsGet whole collection exception",
			variable: variables.ArgsGet,
		},
		{
			name:     "Test Args whole collection exception",
			variable: variables.Args,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			r := NewRule()
			r.Msg, _ = macro.NewMacro("Message")
			r.LogData, _ = macro.NewMacro("Data Message")
			r.ID_ = 1
			r.LogID_ = "1"
			if err := r.AddVariable(tc.variable, "", false); err != nil {
				t.Error(err)
			}
			dummyEqOp := &dummyEqOperator{}
			r.SetOperator(dummyEqOp, "@eq", "0")
			action := &dummyDenyAction{}
			_ = r.AddAction("dummyDeny", action)
			tx := NewWAF().NewTransaction()
			tx.AddGetRequestArgument("test", "0")
			tx.AddGetRequestArgument("other", "0")
			// Remove with empty key should exclude the entire collection
			tx.RemoveRuleTargetByID(1, tc.variable, "", nil)
			var matchedValues multiphaseMatches
			matchdata := r.doEvaluate(debuglog.Noop(), types.PhaseRequestHeaders, tx, &matchedValues, 0, tx.transformationCache)
			if len(matchdata) != 0 {
				t.Errorf("Expected 0 matchdata when whole collection is excluded, got %d", len(matchdata))
			}
			if tx.interruption != nil {
				t.Errorf("Expected no interruption because whole collection is excluded")
			}
		})
	}
}

// Not a profile: the write into the rule is only observable from a concurrent
// transaction.
func TestRemoveRuleTargetDoesNotWriteIntoRule(t *testing.T) {
	r := NewRule()
	r.ID_ = 1
	if err := r.AddVariable(variables.ArgsGet, "", false); err != nil {
		t.Fatal(err)
	}
	// Three exceptions leave spare capacity in the rule's slice, as
	// REQUEST-999-COMMON-EXCEPTIONS-AFTER.conf does for CRS 942420 and 942421.
	for _, key := range []string{"x1", "x2", "x3"} {
		if err := r.AddVariableNegation(variables.ArgsGet, key); err != nil {
			t.Fatal(err)
		}
	}
	r.SetOperator(&dummyEqOperator{}, "@eq", "0")
	exceptions := r.variables[0].Exceptions
	// Without spare capacity append always copies and the check below passes
	// whatever doEvaluate does.
	if cap(exceptions) == len(exceptions) {
		t.Fatal("rule's exception slice has no spare capacity")
	}
	exceptions = exceptions[:cap(exceptions)]
	before := slices.Clone(exceptions)

	tx := NewWAF().NewTransaction()
	tx.AddGetRequestArgument("test", "0")
	tx.RemoveRuleTargetByID(1, variables.ArgsGet, "test", nil)
	var matchedValues multiphaseMatches
	if got := r.doEvaluate(debuglog.Noop(), types.PhaseRequestHeaders, tx, &matchedValues, 0, tx.transformationCache); len(got) != 0 {
		t.Fatalf("removed target still matched: %v", got)
	}
	if !slices.Equal(before, exceptions) {
		t.Error("exclusion from ctl:ruleRemoveTarget was written into the rule shared by all transactions")
	}
}

type dummyFlowAction struct{}

func (*dummyFlowAction) Init(_ plugintypes.RuleMetadata, _ string) error {
	return nil
}

func (*dummyFlowAction) Evaluate(_ plugintypes.RuleMetadata, tx plugintypes.TransactionState) {
	// SkipAfter is used in a improper way, just for testing purposes ensuring that the action has been enforced
	tx.(*Transaction).SkipAfter = "flow action triggered"
}

func (*dummyFlowAction) Type() plugintypes.ActionType {
	return plugintypes.ActionTypeFlow
}

func TestFlowActionIfDetectionOnlyEngine(t *testing.T) {
	r := NewRule()
	r.ID_ = 1
	r.LogID_ = "1"
	r.operator = nil
	action := &dummyFlowAction{}
	_ = r.AddAction("dummyFlowAction", action)
	tx := NewWAF().NewTransaction()
	tx.RuleEngine = types.RuleEngineDetectionOnly

	var matchedValues multiphaseMatches
	matchdata := r.doEvaluate(debuglog.Noop(), types.PhaseRequestHeaders, tx, &matchedValues, 0, tx.transformationCache)
	if len(matchdata) != 1 {
		t.Errorf("Expected 1 matchdata, got %d", len(matchdata))
	}
	if tx.SkipAfter != "flow action triggered" {
		t.Errorf("Expected flow action triggered with DetectionOnly engine")
	}
}

type dummyNonDisruptiveAction struct{}

func (*dummyNonDisruptiveAction) Init(_ plugintypes.RuleMetadata, _ string) error {
	return nil
}

func (*dummyNonDisruptiveAction) Evaluate(_ plugintypes.RuleMetadata, tx plugintypes.TransactionState) {
	tx.(*Transaction).SkipAfter = "action enforced"
}

func (*dummyNonDisruptiveAction) Type() plugintypes.ActionType {
	return plugintypes.ActionTypeNondisruptive
}

func TestMatchVariableRunsActionTypeNondisruptive(t *testing.T) {
	rule := NewRule()
	tx := NewWAF().NewTransaction()
	md := &corazarules.MatchData{}
	action := &dummyNonDisruptiveAction{}
	_ = rule.AddAction("dummyNonDisruptiveAction", action)
	rule.matchVariable(tx, md)
	if tx.SkipAfter != "action enforced" {
		t.Errorf("Expected non disruptive action to be enforced during matchVariable")
	}
}

func TestDisruptiveActionFromChainNotEvaluated(t *testing.T) {
	r := NewRule()
	r.ID_ = 1
	r.LogID_ = "1"
	r.operator = nil
	r.HasChain = true
	action := &dummyNonDisruptiveAction{}
	_ = r.AddAction("dummyNonDisruptiveAction", action)
	chainedRule := NewRule()
	chainedRule.ID_ = 0
	chainedRule.ParentID_ = 1
	chainedRule.LogID_ = "1"
	chainedRule.operator = nil
	chainedAction := &dummyDenyAction{}
	_ = chainedRule.AddAction("dummyDenyAction", chainedAction)
	r.Chain = chainedRule
	tx := NewWAF().NewTransaction()

	var matchedValues multiphaseMatches
	matchdata := r.doEvaluate(debuglog.Noop(), types.PhaseRequestHeaders, tx, &matchedValues, 0, tx.transformationCache)
	if len(matchdata) != 2 {
		t.Errorf("Expected 2 matchdata from a SecActions chained rule (total 2 rules), got %d", len(matchdata))
	}
	if tx.interruption != nil {
		t.Errorf("Unexpected execution of a deny action that is not at the top level of the chain")
	}
}

func TestRuleDetailsTransferredToTransaction(t *testing.T) {
	r := NewRule()
	r.ID_ = 0
	r.ParentID_ = 1
	r.LogID_ = "1"
	r.Capture = true
	r.operator = nil
	tx := NewWAF().NewTransaction()

	var matchedValues multiphaseMatches
	r.doEvaluate(debuglog.Noop(), types.PhaseRequestHeaders, tx, &matchedValues, 0, tx.transformationCache)
	if tx.variables.rule.Get("id")[0] != strconv.Itoa(r.ParentID()) {
		t.Errorf("Expected id: %d (parent id), got %s", r.ParentID(), tx.variables.rule.Get("id")[0])
	}
	if tx.Capture != r.Capture {
		t.Errorf("Expected tx.Capture: %t, got %t", r.Capture, tx.Capture)
	}
}

type dummyEqOperator struct{}

// cacheSizeProbe records the size of the transaction's transformation cache when
// its rule is evaluated, and never matches.
type cacheSizeProbe struct {
	entries int
}

func (p *cacheSizeProbe) Evaluate(tx plugintypes.TransactionState, _ string) bool {
	p.entries = len(tx.(*Transaction).transformationCache)
	return false
}

func (*dummyEqOperator) Evaluate(_ plugintypes.TransactionState, value string) bool {
	return value == "0"
}

func TestSecActionMessagePropagationInMatchData(t *testing.T) {
	r := NewRule()
	r.Msg, _ = macro.NewMacro("Message")
	r.LogData, _ = macro.NewMacro("Data Message")
	r.ID_ = 1
	r.LogID_ = "1"
	// SecAction uses nil operator
	r.operator = nil
	tx := NewWAF().NewTransaction()
	var matchedValues multiphaseMatches
	matchdata := r.doEvaluate(debuglog.Noop(), types.PhaseRequestHeaders, tx, &matchedValues, 0, tx.transformationCache)
	if len(matchdata) != 1 {
		t.Errorf("Expected 1 matchdata from a SecActions rule, got %d", len(matchdata))
	}

	if want, have := r.Msg.String(), matchdata[0].Message(); want != have {
		t.Fatalf("Unexpected Message: want %q, have %q", want, have)
	}
	if want, have := r.LogData.String(), matchdata[0].Data(); want != have {
		t.Fatalf("Unexpected LogData: want %q, have %q", want, have)
	}
}

// TestRuleMsgExpandedInRuleCollection verifies that the rule.msg variable in the TX rule collection
// contains the expanded message (not the raw macro string). This matches ModSecurity behavior,
// ensuring that setvar actions using %{rule.msg} receive the expanded value.
func TestRuleMsgExpandedInRuleCollection(t *testing.T) {
	waf := NewWAF()
	tx := waf.NewTransaction()
	defer tx.Close()

	// Set a TX variable that will be referenced in the rule msg
	if col, ok := tx.Collection(variables.TX).(interface {
		Set(string, []string)
	}); ok {
		col.Set("score", []string{"42"})
	}

	r := NewRule()
	r.Msg, _ = macro.NewMacro("Score is %{tx.score}")
	r.ID_ = 1
	r.LogID_ = "1"
	r.operator = nil // SecAction

	var matchedValues multiphaseMatches
	r.doEvaluate(debuglog.Noop(), types.PhaseRequestHeaders, tx, &matchedValues, 0, tx.transformationCache)

	// rule.msg in the rule collection should be the expanded message
	ruleCol := tx.variables.rule
	msgValues := ruleCol.Get("msg")
	if len(msgValues) == 0 {
		t.Fatal("rule.msg not set in collection")
	}
	got := msgValues[0]
	want := "Score is 42"
	if got != want {
		t.Errorf("rule.msg in collection: want %q (expanded), got %q (raw macro string means bug)", want, got)
	}
}

func TestRuleNegativeVariables(t *testing.T) {
	rule := NewRule()
	if err := rule.AddVariable(variables.RequestURI, "", false); err != nil {
		t.Error(err)
	}
	if rule.variables[0].Variable != variables.RequestURI {
		t.Error("Variable REQUEST_URI was not added")
	}
	if rule.variables[0].KeyRx != nil {
		t.Error("invalid key type for variable")
	}

	if err := rule.AddVariableNegation(variables.RequestURI, "test"); err != nil {
		t.Error(err)
	}

	if len(rule.variables[0].Exceptions) != 1 || rule.variables[0].Exceptions[0].KeyStr != "test" {
		t.Errorf("got %d exceptions", len(rule.variables[0].Exceptions))
	}

	if err := rule.AddVariable(variables.RequestURI, "/test.*/", false); err != nil {
		t.Error(err)
	}

	if rule.variables[1].KeyRx == nil || rule.variables[1].KeyRx.String() != "(?s)test.*" {
		t.Error("variable regex cannot be nil")
	}
}

func TestRuleNegativeVariablesEmtpyRule(t *testing.T) {
	var rule *Rule
	if err := rule.AddVariableNegation(variables.ArgsGet, "test"); err == nil {
		t.Error("Expected error, calling AddVariableNegation for an undefined rule")
	}
}

func TestVariablesRxAreCaseSensitive(t *testing.T) {
	rule := NewRule()
	if err := rule.AddVariable(variables.ArgsGet, "/Som3ThinG/", false); err != nil {
		t.Error(err)
	}
	// the key is kept as written only when the ARGS collections keep key case
	want := "(?s)(?i)Som3ThinG"
	if shouldUseCaseSensitiveNamedCollection {
		want = "(?s)Som3ThinG"
	}
	if rule.variables[0].KeyRx.String() != want {
		t.Errorf("variable key regex: want %q, got %q", want, rule.variables[0].KeyRx.String())
	}
}

func TestVariablesRxAreLowercasedForCaseInsensitiveCollections(t *testing.T) {
	rule := NewRule()
	if err := rule.AddVariable(variables.TX, "/MULTIPART_HEADERS_CONTENT_TYPES_.*/", false); err != nil {
		t.Error(err)
	}
	if rule.variables[0].KeyRx == nil {
		t.Fatal("expected regex to be set")
	}
	if rule.variables[0].KeyRx.String() != "(?s)(?i)MULTIPART_HEADERS_CONTENT_TYPES_.*" {
		t.Errorf("expected lowercased regex for case-insensitive variable TX, got %q", rule.variables[0].KeyRx.String())
	}
}

func TestVariableNegationRxLowercasedForCaseInsensitiveCollections(t *testing.T) {
	rule := NewRule()
	if err := rule.AddVariable(variables.TX, "", false); err != nil {
		t.Error(err)
	}
	if err := rule.AddVariableNegation(variables.TX, "/SOME_PATTERN.*/"); err != nil {
		t.Error(err)
	}
	if len(rule.variables[0].Exceptions) != 1 {
		t.Fatal("expected 1 exception")
	}
	ex := rule.variables[0].Exceptions[0]
	if ex.KeyRx == nil {
		t.Fatal("expected regex exception to be set")
	}
	if ex.KeyRx.String() != "(?s)(?i)SOME_PATTERN.*" {
		t.Errorf("expected lowercased regex for case-insensitive variable TX exception, got %q", ex.KeyRx.String())
	}
}

func TestInferredPhase(t *testing.T) {
	var b inferredPhases

	if b.has(types.PhaseRequestHeaders) ||
		b.has(types.PhaseRequestBody) ||
		b.has(types.PhaseResponseHeaders) ||
		b.has(types.PhaseResponseBody) {
		t.Error("Unexpected phase")
	}

	b.set(types.PhaseRequestHeaders)
	if !b.has(types.PhaseRequestHeaders) {
		t.Error("Expected to have phase")
	}

	b.set(types.PhaseRequestBody)
	if !b.has(types.PhaseRequestBody) {
		t.Error("Expected to have phase")
	}

	b.set(types.PhaseResponseHeaders)
	if !b.has(types.PhaseResponseHeaders) {
		t.Error("Expected to have phase")
	}

	b.set(types.PhaseResponseBody)
	if !b.has(types.PhaseResponseBody) {
		t.Error("Expected to have phase")
	}
}

type dummyDenyAction struct{}

func (*dummyDenyAction) Init(_ plugintypes.RuleMetadata, _ string) error {
	return nil
}

func (*dummyDenyAction) Evaluate(r plugintypes.RuleMetadata, tx plugintypes.TransactionState) {
	rid := r.ID()
	if rid == noID {
		rid = r.ParentID()
	}
	tx.Interrupt(&types.Interruption{
		Status: r.Status(),
		RuleID: rid,
		Action: "deny",
	})
}

func (*dummyDenyAction) Type() plugintypes.ActionType {
	return plugintypes.ActionTypeDisruptive
}

func TestAddAction(t *testing.T) {
	actionName := "action_name"
	rule := NewRule()

	action := &dummyDenyAction{}
	_ = rule.AddAction(actionName, action)

	if rule.actions == nil {
		t.Fatal("Missing action after AddAction")
	}
	if rule.actions[0].Name != actionName {
		t.Errorf("Expected %s, got %s", actionName, rule.actions[0].Name)
	}
	if rule.actions[0].Function != action {
		t.Errorf("Expected %v, got %v", rule.actions[0].Function, action)
	}

}

func TestAddTransformation(t *testing.T) {
	rule := NewRule()
	transformationName := "transformation"
	transformation := func(input string) (string, bool, error) {
		return "Test", true, nil
	}
	err := rule.AddTransformation(transformationName, transformation)
	if err != nil {
		t.Fatalf("Failed to add a transformation: %s", err.Error())
	}
	if rule.transformations == nil {
		t.Fatal("Missing transformation after AddTransformation")
	}
}

func TestAddTransformationEmpty(t *testing.T) {
	rule := NewRule()
	transformationName := ""
	transformation := func(input string) (string, bool, error) {
		return transformationName, true, nil
	}
	err := rule.AddTransformation(transformationName, transformation)
	if err == nil {
		t.Fatalf("Expected error adding a transformation with empty name")
	}
}

func TestClearTransformation(t *testing.T) {
	rule := NewRule()
	transformationName := "trans"
	transformation := func(input string) (string, bool, error) {
		return transformationName, true, nil
	}
	_ = rule.AddTransformation(transformationName, transformation)
	if rule.transformations == nil {
		t.Fatal("Missing transformation after AddTransformation")
	}
	rule.ClearTransformations()
	if len(rule.transformations) > 0 {
		t.Fatal("Expected empty transformations slice after ClearTransformations")
	}
}

var transformationAppendA = func(input string) (string, bool, error) {
	return input + "A", true, nil
}

var transformationAppendB = func(input string) (string, bool, error) {
	return input + "B", true, nil
}

func TestExecuteTransformations(t *testing.T) {
	rule := NewRule()
	_ = rule.AddTransformation("AppendA", transformationAppendA)
	_ = rule.AddTransformation("AppendB", transformationAppendB)
	transformedInput, error := rule.executeTransformations("input")
	if error != nil {
		t.Fatalf("Unexecpted errors executing transformations: %v", error)
	}
	if transformedInput != "inputAB" {
		t.Fatalf("Expected inputAB, got %s", transformedInput)
	}
}

var transformationErrorA = func(input string) (string, bool, error) {
	return "", false, errors.New("errorA")
}
var transformationErrorB = func(input string) (string, bool, error) {
	return "", false, errors.New("errorB")
}

func TestExecuteTransformationsReturnsMultipleErrors(t *testing.T) {
	rule := NewRule()
	_ = rule.AddTransformation("AppendA", transformationErrorA)
	_ = rule.AddTransformation("AppendB", transformationErrorB)
	_, error := rule.executeTransformations("arg")
	if len(error) != 2 {
		t.Fatalf("Expected 2 errors executing transformations that returns errors, got %d", len(error))
	}
	if error[0].Error() != "errorA" {
		t.Errorf("Expected errorA in position error[0], got %s", error[0].Error())
	}
	if error[1].Error() != "errorB" {
		t.Errorf("Expected errorB in position error[1], got %s", error[1].Error())
	}
}

func TestExecuteTransformationsMultiMatch(t *testing.T) {
	rule := NewRule()
	_ = rule.AddTransformation("AppendA", transformationAppendA)
	_ = rule.AddTransformation("AppendB", transformationAppendB)
	transformedInput, error := rule.executeTransformationsMultimatch("input")
	if error != nil {
		t.Fatalf("Unexecpted errors executing transformations: %v", error)
	}
	if len(transformedInput) != 3 {
		t.Errorf("Expected 3 transformed inputs from executeTransformationsMultimatch, got %d", len(transformedInput))
	}
	if transformedInput[0] != "input" {
		t.Errorf("Expected input in position transformedInput[0], got %s", transformedInput[0])
	}
	if transformedInput[1] != "inputA" {
		t.Errorf("Expected inputA in position transformedInput[1], got %s", transformedInput[1])
	}
	if transformedInput[2] != "inputAB" {
		t.Errorf("Expected inputAB in position transformedInput[2], got %s", transformedInput[2])
	}
}

func TestExecuteTransformationsMultiMatchReturnsMultipleErrors(t *testing.T) {
	rule := NewRule()
	_ = rule.AddTransformation("A", transformationErrorA)
	_ = rule.AddTransformation("B", transformationErrorB)
	_, error := rule.executeTransformationsMultimatch("arg")
	if len(error) != 2 {
		t.Fatalf("Expected 2 errors executing transformations that returns errors, got %d", len(error))
	}
	if error[0].Error() != "errorA" {
		t.Errorf("Expected errorA in position error[0], got %s", error[0].Error())
	}
	if error[1].Error() != "errorB" {
		t.Errorf("Expected errorB in position error[1], got %s", error[1].Error())
	}
}

func TestTransformArgSimple(t *testing.T) {
	transformationCache := map[transformationKey]transformationValue{}
	val := "/test" + strings.Repeat("x", minCachedTransformationLen)
	md := &corazarules.MatchData{
		Variable_: variables.RequestURI,
		Key_:      "REQUEST_URI",
		Value_:    val,
		Message_:  "TestMessage",
		Data_:     "TestData",
	}
	rule := NewRule()
	_ = rule.AddTransformation("AppendA", transformationAppendA)
	_ = rule.AddTransformation("AppendB", transformationAppendB)
	arg, errs := rule.transformArg(md, transformationCache)
	if errs != nil {
		t.Fatalf("Unexpected errors executing transformations: %v", errs)
	}
	if arg != val+"AB" {
		t.Errorf("Expected %q, got %q", val+"AB", arg)
	}
	// Prefix caching stores an entry for each transformation step
	if len(transformationCache) != 2 {
		t.Errorf("Expected 2 transformations in cache (one per step), got %d", len(transformationCache))
	}
	// Repeating the same transformation, expecting still two elements in the cache (cache hit)
	arg, errs = rule.transformArg(md, transformationCache)
	if errs != nil {
		t.Fatalf("Unexpected errors executing transformations: %v", errs)
	}
	if arg != val+"AB" {
		t.Errorf("Expected %q, got %q", val+"AB", arg)
	}
	if len(transformationCache) != 2 {
		t.Errorf("Expected 2 transformations in cache, got %d", len(transformationCache))
	}
}

func TestTransformArgPrefixSharing(t *testing.T) {
	transformationCache := map[transformationKey]transformationValue{}
	val := "/test" + strings.Repeat("x", minCachedTransformationLen)
	md := &corazarules.MatchData{
		Variable_: variables.RequestURI,
		Key_:      "REQUEST_URI",
		Value_:    val,
	}

	// Rule 1 has chain: AppendA
	rule1 := NewRule()
	_ = rule1.AddTransformation("AppendA", transformationAppendA)

	// Rule 2 has chain: AppendA, AppendB (shares prefix with rule1)
	rule2 := NewRule()
	_ = rule2.AddTransformation("AppendA", transformationAppendA)
	_ = rule2.AddTransformation("AppendB", transformationAppendB)

	// Evaluate rule1 first — caches the AppendA intermediate
	arg1, errs := rule1.transformArg(md, transformationCache)
	if errs != nil {
		t.Fatalf("Unexpected errors: %v", errs)
	}
	if arg1 != val+"A" {
		t.Errorf("Expected %q, got %q", val+"A", arg1)
	}
	if len(transformationCache) != 1 {
		t.Errorf("Expected 1 cache entry after rule1, got %d", len(transformationCache))
	}

	// Evaluate rule2 — should reuse the cached AppendA result and only compute AppendB
	arg2, errs := rule2.transformArg(md, transformationCache)
	if errs != nil {
		t.Fatalf("Unexpected errors: %v", errs)
	}
	if arg2 != val+"AB" {
		t.Errorf("Expected %q, got %q", val+"AB", arg2)
	}
	// Should now have 2 entries: AppendA (shared) and AppendA+AppendB
	if len(transformationCache) != 2 {
		t.Errorf("Expected 2 cache entries after rule2 (prefix reuse), got %d", len(transformationCache))
	}
}

func TestClearTransformationsResetsID(t *testing.T) {
	transformationCache := map[transformationKey]transformationValue{}
	val := "test" + strings.Repeat("x", minCachedTransformationLen)
	md := &corazarules.MatchData{
		Variable_: variables.RequestURI,
		Key_:      "REQUEST_URI",
		Value_:    val,
	}

	// Rule A: t:AppendA, t:none, t:AppendB — effective chain is only AppendB
	ruleA := NewRule()
	_ = ruleA.AddTransformation("AppendA", transformationAppendA)
	ruleA.ClearTransformations()
	_ = ruleA.AddTransformation("AppendB", transformationAppendB)

	// Rule B: t:AppendA, t:AppendB — effective chain is AppendA then AppendB
	ruleB := NewRule()
	_ = ruleB.AddTransformation("AppendA", transformationAppendA)
	_ = ruleB.AddTransformation("AppendB", transformationAppendB)

	argA, _ := ruleA.transformArg(md, transformationCache)
	argB, _ := ruleB.transformArg(md, transformationCache)

	if argA != val+"B" {
		t.Errorf("Rule A (t:none resets): expected %q, got %q", val+"B", argA)
	}
	if argB != val+"AB" {
		t.Errorf("Rule B (t:AppendA,t:AppendB): expected %q, got %q", val+"AB", argB)
	}
	// They must produce different results — if ClearTransformations didn't reset the ID,
	// they'd collide in the cache and one would get the wrong result.
	if argA == argB {
		t.Error("Rule A and Rule B produced the same result — ClearTransformations likely didn't reset transformationsID")
	}
	if len(transformationCache) != 3 {
		t.Errorf("Expected 3 cache entries (B, A, A+B), got %d", len(transformationCache))
	}
}

// TestTransformArgPrefixSharingKeepsErrors is not a profile because it asserts on the
// errors transformArg returns, which only reach the debug log.
func TestTransformArgPrefixSharingKeepsErrors(t *testing.T) {
	failWith := func(msg string) plugintypes.Transformation {
		return func(string) (string, bool, error) { return "", false, errors.New(msg) }
	}
	newRule := func(last string) *Rule {
		rule := NewRule()
		for _, name := range []string{"fail1", "fail2", "fail3", last} {
			_ = rule.AddTransformation(name, failWith(name))
		}
		return rule
	}
	transformationCache := map[transformationKey]transformationValue{}
	md := &corazarules.MatchData{
		Variable_: variables.RequestURI,
		Key_:      "REQUEST_URI",
		Value_:    "/test" + strings.Repeat("x", minCachedTransformationLen),
	}

	// ruleA and ruleB share a three-step prefix and differ in the last step.
	ruleA, ruleB := newRule("fail4a"), newRule("fail4b")
	_, _ = ruleA.transformArg(md, transformationCache)
	_, _ = ruleB.transformArg(md, transformationCache)

	tests := []struct {
		name string
		rule *Rule
		want string
	}{
		{name: "rule that cached the prefix", rule: ruleA, want: "fail4a"},
		{name: "rule that reused the prefix", rule: ruleB, want: "fail4b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, errs := tt.rule.transformArg(md, transformationCache)
			if len(errs) != 4 {
				t.Fatalf("got %d errors, want 4", len(errs))
			}
			if got := errs[3].Error(); got != tt.want {
				t.Errorf("last error is %q, want %q", got, tt.want)
			}
		})
	}
}

// TestTransformationCacheable checks variable-level cache eligibility directly,
// independently of minCachedTransformationLen (counts and ARGS_COMBINED_SIZE
// produce short values that would also bypass the length threshold).
func TestTransformationCacheable(t *testing.T) {
	tests := []struct {
		name string
		rv   ruleVariableParams
		want bool
	}{
		{
			name: "plain collection variable",
			rv:   ruleVariableParams{Variable: variables.ArgsGet},
			want: true,
		},
		{
			name: "count variable",
			rv:   ruleVariableParams{Variable: variables.ArgsGet, Count: true},
			want: false,
		},
		{
			name: "ARGS_COMBINED_SIZE",
			rv:   ruleVariableParams{Variable: variables.ArgsCombinedSize},
			want: false,
		},
		{
			name: "TX",
			rv:   ruleVariableParams{Variable: variables.TX},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := transformationCacheable(tt.rv); got != tt.want {
				t.Errorf("transformationCacheable(%+v) = %t, want %t", tt.rv, got, tt.want)
			}
		})
	}
}

// TestTransformationCacheAcrossRules checks which values the per-phase cache holds
// when several rules share a target and a transformation chain. It is not a profile
// because it asserts on the number of transformation runs and of cache entries, which
// no profile output exposes.
func TestTransformationCacheAcrossRules(t *testing.T) {
	const (
		nRules = 5
		nArgs  = 10
	)

	tests := []struct {
		name     string
		variable variables.RuleVariable
		key      string
		count    bool
		valueLen int
		// wantRuns is how many times the transformation runs in the phase
		wantRuns int
		// wantEntries is the cache size by the last rule of the phase
		wantEntries int
	}{
		{
			// Map-backed collections return FindAll() results in Go map iteration
			// order, so the entries must not depend on an argument's position.
			name:        "collection values run once and are shared by every rule",
			variable:    variables.ArgsGet,
			wantRuns:    nArgs,
			wantEntries: nArgs,
		},
		{
			name:        "short collection values below threshold run for every rule and are not cached",
			variable:    variables.ArgsGet,
			valueLen:    minCachedTransformationLen - 1,
			wantRuns:    nRules * nArgs,
			wantEntries: 0,
		},
		{
			name:        "TX runs for every rule and is not cached",
			variable:    variables.TX,
			key:         "probe",
			wantRuns:    nRules,
			wantEntries: 0,
		},
		{
			name:        "count runs for every rule and is not cached",
			variable:    variables.ArgsGet,
			count:       true,
			wantRuns:    nRules,
			wantEntries: 0,
		},
		{
			name:        "ARGS_COMBINED_SIZE runs for every rule and is not cached",
			variable:    variables.ArgsCombinedSize,
			wantRuns:    nRules,
			wantEntries: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runs := 0
			waf := NewWAF()
			waf.RuleEngine = types.RuleEngineOn

			for i := range nRules {
				r := NewRule()
				r.ID_ = 1000 + i
				r.LogID_ = strconv.Itoa(1000 + i)
				r.Phase_ = types.PhaseRequestHeaders
				if err := r.AddVariable(tt.variable, tt.key, tt.count); err != nil {
					t.Fatal(err)
				}
				if err := r.AddTransformation("countingAppendA", func(v string) (string, bool, error) {
					runs++
					return v + "A", true, nil
				}); err != nil {
					t.Fatal(err)
				}
				// never matches, so evaluation always walks every argument
				r.SetOperator(&dummyEqOperator{}, "@eq", "0")
				if err := waf.Rules.Add(r); err != nil {
					t.Fatal(err)
				}
			}

			// The cache is emptied when the phase ends, so a last rule reads its size.
			probe := &cacheSizeProbe{entries: -1}
			pr := NewRule()
			pr.ID_ = 2000
			pr.LogID_ = "2000"
			pr.Phase_ = types.PhaseRequestHeaders
			if err := pr.AddVariable(variables.ArgsGet, "arg0", false); err != nil {
				t.Fatal(err)
			}
			pr.SetOperator(probe, "@probe", "")
			if err := waf.Rules.Add(pr); err != nil {
				t.Fatal(err)
			}

			valueLen := tt.valueLen
			if valueLen == 0 {
				valueLen = minCachedTransformationLen
			}
			tx := waf.NewTransaction()
			for i := range nArgs {
				prefix := fmt.Sprintf("value-%d-", i)
				val := prefix + strings.Repeat("x", max(0, valueLen-len(prefix)))
				tx.AddGetRequestArgument(fmt.Sprintf("arg%d", i), val[:valueLen])
			}
			tx.variables.tx.Set("probe", []string{strings.Repeat("v", valueLen)})
			tx.ProcessRequestHeaders()

			if runs != tt.wantRuns {
				t.Errorf("transformation ran %d times, want %d", runs, tt.wantRuns)
			}
			if probe.entries != tt.wantEntries {
				t.Errorf("cache holds %d entries by the last rule of the phase, want %d", probe.entries, tt.wantEntries)
			}
			if got := len(tx.transformationCache); got != 0 {
				t.Errorf("cache holds %d entries after the phase, want 0", got)
			}
			if err := tx.Close(); err != nil {
				t.Fatal(err)
			}
			if got := len(tx.transformationCache); got != 0 {
				t.Errorf("cache holds %d entries after Close, want 0", got)
			}
		})
	}
}

// TestTransformationCacheRepeatedKeys: values stored under one key share the key
// string, so the cache must tell them apart by value: rule 2 has to see "0" on every
// request, whatever order ARGS_GET returns its values in. It is not a profile because
// a regression only shows on some map iteration orders, so it needs many runs.
func TestTransformationCacheRepeatedKeys(t *testing.T) {
	benign := strings.Repeat("b", minCachedTransformationLen)
	target := strings.Repeat("0", minCachedTransformationLen)
	// Map target to "0" so dummyEqOperator matches it while both inputs stay cached.
	markTarget := func(v string) (string, bool, error) {
		if v == target {
			return "0", true, nil
		}
		return v, false, nil
	}
	waf := NewWAF()
	waf.RuleEngine = types.RuleEngineOn
	for _, id := range []int{1, 2} {
		r := NewRule()
		r.ID_, r.LogID_, r.Phase_ = id, strconv.Itoa(id), types.PhaseRequestHeaders
		if err := r.AddVariable(variables.ArgsGet, "", false); err != nil {
			t.Fatal(err)
		}
		if err := r.AddTransformation("markTarget", markTarget); err != nil {
			t.Fatal(err)
		}
		r.SetOperator(&dummyEqOperator{}, "@eq", "0") // matches only "0"
		if err := waf.Rules.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	for i := range 2000 {
		tx := waf.NewTransaction()
		tx.AddGetRequestArgument("q", benign)
		tx.AddGetRequestArgument("q", target)
		for _, k := range []string{"a", "b", "c", "d", "e", "f"} {
			tx.AddGetRequestArgument(k, strings.Repeat("x", minCachedTransformationLen))
		}
		tx.ProcessRequestHeaders()
		matched := false
		for _, mr := range tx.matchedRules {
			matched = matched || mr.Rule().ID() == 2
		}
		if err := tx.Close(); err != nil {
			t.Fatal(err)
		}
		if !matched {
			t.Fatalf("iteration %d: rule 2 did not see the repeated key's second value", i)
		}
	}
}

func TestCaptureNotPropagatedToInnerChainRule(t *testing.T) {
	r := NewRule()
	r.ID_ = 1
	r.LogID_ = "1"
	r.operator = nil
	r.HasChain = true
	r.Phase_ = 1
	r.Capture = true
	chainedRule := NewRule()
	chainedRule.ID_ = 0
	chainedRule.ParentID_ = 1
	chainedRule.LogID_ = "1"
	chainedRule.operator = nil
	chainedRule.Capture = false
	r.Chain = chainedRule
	tx := NewWAF().NewTransaction()
	var matchedValues multiphaseMatches
	r.doEvaluate(debuglog.Noop(), types.PhaseRequestHeaders, tx, &matchedValues, 0, tx.transformationCache)
	// We expect that capture is false after doEvaluate.
	if tx.Capture {
		t.Errorf("Expected capture to be false. The parent rule enables capture, but inner rule should disable it.")
	}
}

func TestExpandMacroAfterWholeRuleEvaluation(t *testing.T) {
	r := NewRule()
	r.ID_ = 1
	r.LogID_ = "1"
	r.operator = nil
	r.HasChain = true
	r.Phase_ = 1
	r.Msg, _ = macro.NewMacro("%{MATCHED_VAR_NAME}-msg")
	r.LogData, _ = macro.NewMacro("%{MATCHED_VAR_NAME}-data")
	action := &dummyNonDisruptiveAction{}
	_ = r.AddAction("dummyNonDisruptiveAction", action)
	chainedRule := NewRule()
	chainedRule.ID_ = 0
	chainedRule.ParentID_ = 1
	chainedRule.LogID_ = "1"
	chainedRule.operator = nil

	_ = r.AddVariable(variables.RequestURI, "", false)
	// ArgsGet is the variable matched by the inner rule. We expect that MATCHED_VAR_NAME
	// will be ARGS_GET being the last variable matched
	_ = chainedRule.AddVariable(variables.ArgsGet, "", false)
	dummyEqOp := &dummyEqOperator{}
	r.SetOperator(dummyEqOp, "@eq", "0")
	chainedRule.SetOperator(dummyEqOp, "@eq", "0")

	r.Chain = chainedRule
	tx := NewWAF().NewTransaction()
	tx.ProcessURI("0", "GET", "HTTP/1.1")
	tx.AddGetRequestArgument("test", "0")

	var matchedValues multiphaseMatches
	matchdata := r.doEvaluate(debuglog.Noop(), types.PhaseRequestHeaders, tx, &matchedValues, 0, tx.transformationCache)
	if len(matchdata) != 2 {
		t.Errorf("Expected 2 matchdata from a chained rule (total 2 rules), got %d", len(matchdata))
	}
	if matchdata[0].Message() != "ARGS_GET:test-msg" {
		t.Errorf("Expected ArgsGet-msg, got %s", matchdata[0].Message())
	}
	if matchdata[0].Data() != "ARGS_GET:test-data" {
		t.Errorf("Expected ArgsGet-data, got %s", matchdata[0].Data())
	}
}

func TestMatchRecordedByRuleIdentity(t *testing.T) {
	newLink := func(parentID int) *Rule {
		c := NewRule()
		c.ParentID_ = parentID
		c.operator = nil
		return c
	}
	tests := map[string]struct {
		build       func() *Rule
		wantMatched int
	}{
		"rule with id": {
			build: func() *Rule {
				r := NewRule()
				r.ID_ = 1
				r.operator = nil
				return r
			},
			wantMatched: 1,
		},
		"rule without id": {
			build: func() *Rule {
				r := NewRule()
				r.operator = nil
				return r
			},
			wantMatched: 1,
		},
		"secmarker": {
			build: func() *Rule {
				r := NewRule()
				r.SecMark_ = "END"
				r.operator = nil
				return r
			},
			wantMatched: 0,
		},
		"three-rule chain without id": {
			build: func() *Rule {
				r := NewRule()
				r.operator = nil
				r.HasChain = true
				l1 := newLink(noID)
				l1.HasChain = true
				l1.Chain = newLink(noID)
				r.Chain = l1
				return r
			},
			wantMatched: 1,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			r := tc.build()
			r.Severity_ = types.RuleSeverityCritical
			tx := NewWAF().NewTransaction()
			var collective multiphaseMatches
			r.doEvaluate(debuglog.Noop(), types.PhaseRequestHeaders, tx, &collective, chainLevelZero, tx.transformationCache)
			if got := len(tx.matchedRules); got != tc.wantMatched {
				t.Errorf("matched rules: want %d, got %d", tc.wantMatched, got)
			}
			wantSeverity := "255"
			if tc.wantMatched > 0 {
				wantSeverity = strconv.Itoa(types.RuleSeverityCritical.Int())
			}
			if got := tx.variables.highestSeverity.Get(); got != wantSeverity {
				t.Errorf("highest severity: want %s, got %s", wantSeverity, got)
			}
		})
	}
}

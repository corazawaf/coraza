// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"regexp"
	"testing"

	"github.com/corazawaf/coraza/v3/types/variables"
)

func TestRemoveRuleTargetByIDKeepsEachExclusionOnce(t *testing.T) {
	tx := NewWAF().NewTransaction()
	rx := regexp.MustCompile("^a")
	tx.RemoveRuleTargetByID(1, variables.Args, "action", nil)
	tx.RemoveRuleTargetByID(1, variables.Args, "action", rx)
	tx.RemoveRuleTargetByID(1, variables.RequestHeaders, "action", nil)
	tx.RemoveRuleTargetByID(1, variables.Args, "other", nil)
	tx.RemoveRuleTargetByID(2, variables.Args, "action", nil)
	want := len(tx.ruleRemoveTargetByID[1])
	for i := 0; i < 5000; i++ {
		tx.RemoveRuleTargetByID(1, variables.Args, "action", nil)
		tx.RemoveRuleTargetByID(1, variables.Args, "action", rx)
		tx.RemoveRuleTargetByID(1, variables.RequestHeaders, "action", nil)
		tx.RemoveRuleTargetByID(1, variables.Args, "other", nil)
		tx.RemoveRuleTargetByID(2, variables.Args, "action", nil)
	}
	if got := len(tx.ruleRemoveTargetByID[1]); got != want {
		t.Errorf("rule 1 holds %d exclusions after repeats, want %d", got, want)
	}
	if want < 4 {
		t.Errorf("distinct exclusions were merged: %d", want)
	}
	if got := len(tx.ruleRemoveTargetByID[2]); got == 0 || got > want {
		t.Errorf("rule 2 holds %d", got)
	}
}

func TestRepeatedExclusionKeepsGetFieldCheap(t *testing.T) {
	tx := NewWAF().NewTransaction()
	for i := 0; i < 2000; i++ {
		tx.AddGetRequestArgument("action", "edit")
	}
	for i := 0; i < 4000; i++ {
		tx.RemoveRuleTargetByID(1, variables.Args, "post_title", nil)
	}
	rv := ruleVariableParams{Variable: variables.Args}
	for _, e := range tx.ruleRemoveTargetByID[1] {
		rv.Exceptions = append(rv.Exceptions, ruleVariableException{KeyStr: e.KeyStr, KeyRx: e.KeyRx})
	}
	if len(rv.Exceptions) > 2 {
		t.Errorf("%d exceptions for one exclusion", len(rv.Exceptions))
	}
	if n, all := len(tx.GetField(rv)), len(tx.Variables().ArgsGet().FindAll()); n != all || n == 0 {
		t.Errorf("got %d matches of %d arguments", n, all)
	}
}

func TestRemoveRuleTargetByIDSkipsIDZero(t *testing.T) {
	tx := NewWAF().NewTransaction()
	tx.RemoveRuleTargetByIDs([]int{noID, noID}, variables.Args, "action", nil)
	if tx.ruleRemoveTargetByID != nil {
		t.Errorf("a removal for ID 0 made the map: %v", tx.ruleRemoveTargetByID)
	}
}

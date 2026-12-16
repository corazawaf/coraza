// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"strings"
	"testing"
	"unsafe"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/operators"
	"github.com/corazawaf/coraza/v3/internal/transformations"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

type countingOp struct {
	plugintypes.Operator
	hits *int
}

func (c countingOp) Evaluate(tx plugintypes.TransactionState, v string) bool {
	ok := c.Operator.Evaluate(tx, v)
	if ok {
		*c.hits++
	}
	return ok
}

// The per-phase transformation cache must stay bounded, and rules must still match.
func TestTransformationCacheBounded(t *testing.T) {
	waf := NewWAF()
	op, err := operators.Get("contains", plugintypes.OperatorOptions{Arguments: "abc"})
	if err != nil {
		t.Fatal(err)
	}
	hits := 0
	for id, names := range [][]string{
		{"lowercase", "removeWhitespace"},
		{"lowercase", "removeWhitespace", "removeNulls"},
	} {
		r := NewRule()
		r.ID_, r.LogID_, r.Log = 1000+id, "x", true
		r.Phase_ = types.PhaseRequestHeaders
		r.operator = &ruleOperatorParams{Operator: countingOp{op, &hits}, Function: "@contains"}
		for _, n := range names {
			fn, err := transformations.GetTransformation(n)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.AddTransformation(n, fn); err != nil {
				t.Fatal(err)
			}
		}
		r.variables = append(r.variables, ruleVariableParams{Variable: variables.ArgsGet})
		if err := waf.Rules.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	tx := waf.NewTransaction()
	defer tx.Close()
	// Invalid UTF-8 bytes triple in size under lowercase, so each step stores a fresh copy.
	val := strings.Repeat("\xff", 512*1024) + "ABC"
	for i := 0; i < 20; i++ {
		tx.AddGetRequestArgument("a"+string(rune('a'+i)), val)
	}
	waf.Rules.Eval(types.PhaseRequestHeaders, tx)
	// Count each distinct string once: entries may share one.
	type sk struct {
		p *byte
		n int
	}
	seen := map[sk]bool{}
	total := 0
	for _, v := range tx.transformationCache {
		k := sk{unsafe.StringData(v.arg), len(v.arg)}
		if !seen[k] {
			seen[k] = true
			total += len(v.arg)
		}
	}
	if total > 8<<20 {
		t.Errorf("transformation cache holds %d bytes, want at most 8 MiB", total)
	}
	// Every argument matches both rules, cached or not.
	if hits != 40 {
		t.Errorf("operator matched %d times, want 40", hits)
	}
}

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

// A macro argument is the same string for every value, so repeated
// evaluations must not parse (or copy) it again.
func TestNumericMacroArgumentParsedOnce(t *testing.T) {
	ops := map[string]func(plugintypes.OperatorOptions) (plugintypes.Operator, error){
		"le": newLE, "lt": newLT, "ge": newGE, "gt": newGT, "eq": newEq,
	}
	tx := corazawaf.NewWAF().NewTransaction()
	tx.Variables().TX().Set("big", []string{strings.Repeat("1", 1<<20)})
	for name, ctor := range ops {
		t.Run(name, func(t *testing.T) {
			op, err := ctor(plugintypes.OperatorOptions{Arguments: "%{tx.big}"})
			if err != nil {
				t.Fatal(err)
			}
			arg := numericArg(op)
			op.Evaluate(tx, "1")
			first := arg.last.Load()
			for i := 0; i < 20; i++ {
				op.Evaluate(tx, "1")
			}
			// Parsing stores a new entry; scanning the 1 MiB of digits again would replace it.
			if arg.last.Load() != first {
				t.Error("the unchanged argument was parsed again")
			}
		})
	}
}

func numericArg(op plugintypes.Operator) *intArg {
	switch o := op.(type) {
	case *le:
		return &o.arg
	case *lt:
		return &o.arg
	case *ge:
		return &o.arg
	case *gt:
		return &o.arg
	case *eq:
		return &o.arg
	}
	panic("not a numeric operator")
}

func TestNumericMacroArgumentChanges(t *testing.T) {
	tx := corazawaf.NewWAF().NewTransaction()
	op, err := newLE(plugintypes.OperatorOptions{Arguments: "%{tx.lim}"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		lim, v string
		want   bool
	}{{"5", "5", true}, {"5", "6", false}, {"9", "6", true}, {"x", "1", false}, {"x", "0", true}, {"5", "5", true}} {
		tx.Variables().TX().Set("lim", []string{c.lim})
		if got := op.Evaluate(tx, c.v); got != c.want {
			t.Errorf("lim=%q v=%q: got %v want %v", c.lim, c.v, got, c.want)
		}
	}
}

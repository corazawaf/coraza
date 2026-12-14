// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

type strOp struct {
	ctor func(plugintypes.OperatorOptions) (plugintypes.Operator, error)
	ref  func(value, data string) bool
}

var strOps = map[string]strOp{
	"streq":      {newStrEq, func(v, d string) bool { return d == v }},
	"beginsWith": {newBeginsWith, strings.HasPrefix},
	"endsWith":   {newEndsWith, strings.HasSuffix},
	"contains":   {newContains, strings.Contains},
	"strmatch":   {newStrmatch, strings.Contains},
}

// A macro result longer than the value cannot match, so it must not be built.
func TestStringOperatorsDoNotCopyLongMacro(t *testing.T) {
	tx := corazawaf.NewWAF().NewTransaction()
	tx.Variables().TX().Set("big", []string{strings.Repeat("a", 1<<20)})
	for name, o := range strOps {
		t.Run(name, func(t *testing.T) {
			op, err := o.ctor(plugintypes.OperatorOptions{Arguments: "x%{tx.big}"})
			if err != nil {
				t.Fatal(err)
			}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			for i := 0; i < 20; i++ {
				if op.Evaluate(tx, "y") {
					t.Fatal("must not match")
				}
			}
			runtime.ReadMemStats(&after)
			if n := after.TotalAlloc - before.TotalAlloc; n > 64<<10 {
				t.Errorf("allocated %d bytes, want under 64 KiB", n)
			}
		})
	}
}

// Answers equal the plain string function on the expanded text.
func TestStringOperatorsAnswersUnchanged(t *testing.T) {
	tx := corazawaf.NewWAF().NewTransaction()
	tx.Variables().TX().Set("m", []string{"ab"})
	vals := []string{"", "a", "ab", "abc", "xab", "abx", "xabx", "ba", "x"}
	args := []string{"%{tx.m}", "x%{tx.m}", "%{tx.m}x", "x%{tx.m}x", "%{tx.m}%{tx.m}", "%{tx.missing}", "x%{tx.missing}y", "plain", "%{tx.m}%{tx.missing}"}
	exp := map[string]string{"%{tx.m}": "ab", "x%{tx.m}": "xab", "%{tx.m}x": "abx", "x%{tx.m}x": "xabx", "%{tx.m}%{tx.m}": "abab",
		"%{tx.missing}": "", "x%{tx.missing}y": "xy", "plain": "plain", "%{tx.m}%{tx.missing}": "ab"}
	for name, o := range strOps {
		for _, a := range args {
			op, err := o.ctor(plugintypes.OperatorOptions{Arguments: a})
			if err != nil {
				t.Fatal(err)
			}
			for _, v := range vals {
				if got, want := op.Evaluate(tx, v), o.ref(v, exp[a]); got != want {
					t.Errorf("%s arg %q value %q: got %v want %v", name, a, v, got, want)
				}
			}
		}
	}
}

// A macro without a key reads the collection's first member; copying every
// member for each value made @streq %{ARGS} on ARGS quadratic. Not a profile:
// profiles cannot assert allocation counts.
func TestKeylessMacroDoesNotCopyCollection(t *testing.T) {
	tx := corazawaf.NewWAF().NewTransaction()
	for i := 0; i < 1000; i++ {
		tx.AddGetRequestArgument("a"+strconv.Itoa(i), "v")
	}
	op, err := newStrEq(plugintypes.OperatorOptions{Arguments: "%{ARGS}"})
	if err != nil {
		t.Fatal(err)
	}
	if !op.Evaluate(tx, "v") {
		t.Fatal("want the first argument's value")
	}
	if n := testing.AllocsPerRun(10, func() { op.Evaluate(tx, "v") }); n != 0 {
		t.Errorf("allocated %v times per value, want 0", n)
	}
}

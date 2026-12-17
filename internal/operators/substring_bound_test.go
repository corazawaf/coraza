// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"strings"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

// A long macro argument made to collide with the standard library's hash
// search must still be searched in linear time.
func TestSubstringOperatorsAreLinearOnLongMacro(t *testing.T) {
	const k = 512 << 10
	needle := strings.Repeat("a", k) + "xMfYA"
	hay := strings.Repeat("a", 3*k)
	tx := corazawaf.NewWAF().NewTransaction()
	tx.Variables().TX().Set("n", []string{needle})
	tx.Variables().TX().Set("h", []string{hay})
	tests := []struct {
		name  string
		ctor  func(plugintypes.OperatorOptions) (plugintypes.Operator, error)
		arg   string
		value string
	}{
		{"strmatch", newStrmatch, "%{tx.n}", hay},
		{"contains", newContains, "%{tx.n}", hay},
		{"within", newWithin, "%{tx.h}", needle},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			op, err := tc.ctor(plugintypes.OperatorOptions{Arguments: tc.arg})
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			got := op.Evaluate(tx, tc.value)
			if got {
				t.Error("must not match")
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("took %v, want under 2s", d)
			}
		})
	}
}

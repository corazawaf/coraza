// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func TestRxStoresNineGroups(t *testing.T) {
	tests := []struct {
		name, pattern, value string
	}{
		{"regular", `(1)(2)(3)(4)(5)(6)(7)(8)(9)`, "123456789"},
		{"binary", `(1)(2)(3)(4)(5)(6)(7)(8)(9)\xac?`, "123456789"},
		{"ten groups keeps nine", `(1)(2)(3)(4)(5)(6)(7)(8)(9)(0)`, "1234567890"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			op, err := newRX(plugintypes.OperatorOptions{Arguments: tt.pattern})
			if err != nil {
				t.Fatal(err)
			}
			tx := newTestTx()
			tx.Capture = true
			if !op.Evaluate(tx, tt.value) {
				t.Fatal("expected a match")
			}
			for i := 1; i <= 9; i++ {
				want := string(rune('0' + i))
				if got := tx.Variables().TX().Get(want); len(got) != 1 || got[0] != want {
					t.Errorf("TX:%d = %q, want %q", i, got, want)
				}
			}
		})
	}
}

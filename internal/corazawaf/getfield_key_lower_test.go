// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"runtime"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/types/variables"
)

func TestGetFieldDoesNotLowerKeyPerValue(t *testing.T) {
	key := strings.Repeat("\x80", 20000)
	for _, tc := range []struct {
		name string
		ex   []ruleVariableParams
	}{
		{"no exceptions", nil},
		{"one exception", []ruleVariableParams{{KeyStr: "other"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := NewWAF().NewTransaction()
			col := tx.Variables().MultipartPartHeaders()
			for i := 0; i < 500; i++ {
				col.Add(key, "v")
			}
			rv := ruleVariableParams{Variable: variables.MultipartPartHeaders}
			for _, e := range tc.ex {
				rv.Exceptions = append(rv.Exceptions, ruleVariableException{KeyStr: e.KeyStr})
			}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			var n int
			for i := 0; i < 5; i++ {
				n = len(tx.GetField(rv))
			}
			runtime.ReadMemStats(&after)
			if n != 500 {
				t.Fatalf("got %d matches", n)
			}
			// A per-value lower-case of the 20,000 byte key is 30 MB per call.
			if d := after.TotalAlloc - before.TotalAlloc; d > 2<<20 {
				t.Errorf("5 GetField calls allocated %d bytes", d)
			}
		})
	}
}

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func TestNumericOperatorsReadLeadingNumber(t *testing.T) {
	tests := []struct {
		op    string
		arg   string
		value string
		want  bool
	}{
		{"gt", "100", "5000", true},
		{"gt", "100", "5000abc", true},
		{"gt", "100", " 5000", true},
		{"gt", "100", "\t5000", true},
		{"gt", "100", "5000 ", true},
		{"gt", "100", "5000.0", true},
		{"gt", "100", "5000\x00", true},
		{"gt", "100", "+5000", true},
		{"gt", "100", "-5000", false},
		{"gt", "100", "abc5000", false},
		{"gt", "100", "", false},
		{"gt", "100", "99999999999999999999999", true},
		{"ge", "100", "100x", true},
		{"ge", "100", "99x", false},
		{"lt", "100", "5000abc", false},
		{"lt", "100", "50abc", true},
		{"le", "100", "5000.0", false},
		{"le", "100", "100.9", true},
		{"eq", "5000", "5000abc", true},
		{"eq", "5000", " 5000", true},
		{"eq", "5000", "5000.0", true},
		{"eq", "5000", "5001abc", false},
		{"eq", "0", "abc", true},
		{"eq", "1", "1.0", true},
	}
	for _, tc := range tests {
		t.Run(tc.op+"/"+tc.arg+"/"+tc.value, func(t *testing.T) {
			op, err := Get(tc.op, plugintypes.OperatorOptions{Arguments: tc.arg})
			if err != nil {
				t.Fatal(err)
			}
			if got := op.Evaluate(nil, tc.value); got != tc.want {
				t.Errorf("@%s %s on %q: got %v, want %v", tc.op, tc.arg, tc.value, got, tc.want)
			}
		})
	}
}

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

// Expressions with a byte escape run on the byte matcher, which must get the same flags.
func TestRxByteMatcherDotall(t *testing.T) {
	tests := []struct {
		pattern, input string
		want           bool
	}{
		{`hello.*world[\xa0]?`, "hello\nworld", true},
		{`hello.*world[\xa0]?`, "hello world", true},
		{`hello.*world[\xa0]?`, "hello", false},
		{`\xff\xd8.*<\?php`, "\xff\xd8\n<?php", true},
		{`\xff\xd8.*<\?php`, "\xff\xd8x<?php", true},
		{`\$+[A-Z_a-z\x7f-\x{ff}]+\(.*\)`, "$a(\n1)", true},
		{`(?-s)hello.*world[\xa0]?`, "hello\nworld", false},
		{`hello.*world[\xa0]?`, "hello\x80\nworld", true},
	}
	run(t, tests)
}

func run(t *testing.T, tests []struct {
	pattern, input string
	want           bool
}) {
	waf := corazawaf.NewWAF()
	for _, tc := range tests {
		t.Run(tc.pattern+"/"+tc.input, func(t *testing.T) {
			op, err := newRX(plugintypes.OperatorOptions{Arguments: tc.pattern})
			if err != nil {
				t.Fatal(err)
			}
			if got := op.Evaluate(waf.NewTransaction(), tc.input); got != tc.want {
				t.Errorf("%q on %q: got %v, want %v", tc.pattern, tc.input, got, tc.want)
			}
		})
	}
}

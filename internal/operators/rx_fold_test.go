// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestRxCaseFoldAsciiOnly(t *testing.T) {
	const kelvin, longS = "K", "ſ"
	tests := []struct {
		pattern string
		input   string
		want    bool
	}{
		{`(?i)select`, "SELECT", true},
		{`(?i)select`, longS + "elect", false},
		{`(?i)k`, "K", true},
		{`(?i)k`, kelvin, false},
		{`(?i)[a-z]`, "K", true},
		{`(?i)[a-z]`, kelvin, false},
		{`(?i)^[a-z0-9_]+$`, "kate", true},
		{`(?i)^[a-z0-9_]+$`, kelvin + "ate", false},
		{`(?i)[^a-z0-9_]`, kelvin, true},
		{`(?i)[^a-z0-9_]`, longS, true},
		{`(?i)[^a-z0-9_]`, "k", false},
		{`(?i)[^a-z0-9_]`, "K", false},
		{`(?i)[^\x00-\x7f]`, kelvin, true},
		{`(?i)\W`, longS, true},
		{`(?i)\w`, "K", true},
		{`(?i:k)`, kelvin, false},
		{`(?i)k(?-i)K`, "kK", true},
		{`(?i)k(?-i)K`, "kk", false},
		{`((?i)k)K`, "kK", true},
		{`((?i)k)K`, "kk", false},
		{`(?i)\Qk.\E`, "K.", true},
		{`(?i)\Qk.\E`, kelvin + ".", false},
		{`(?i)\Qk.\E`, "Kx", false},
		{`(?i)\x6b`, "K", true},
		{`(?i)\x6b`, kelvin, false},
		{`(?i)[[:upper:]]`, "a", true},
		{`(?i)[k-m]`, "L", true},
		{`(?i)[\]k]`, "K", true},
		{`(?i)[a-z0-]`, "M", true},
		{`(?i)[a-z0-]`, "-", true},
		{`(?i)[a-z0-]`, "=", false},
		{`(?i)[^Z-]`, "a", true},
		{`(?i)[^Z-]`, "z", false},
		{`(?i)[^Z-]`, "-", false},
		{`(?is)k`, "K", true},
		{`(?i-s)k`, "K", true},
		{`(?i)(?P<n>k)`, "K", true},
		{`(?i)é`, "É", false},
		{`(?i)\101`, "a", true},
		{`(?i)\p{Lu}`, "a", true},
		{`(?i)\\p\\k`, `\p\` + kelvin, false},
		{`K`, "k", false},
		{`k`, kelvin, false},
		{`[^a-z]`, kelvin, true},
	}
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

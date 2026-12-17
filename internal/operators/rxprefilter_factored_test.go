// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"regexp"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

// The prefilter may only skip inputs the plain regex also rejects.
func TestPrefilterFactoredBranchKeepsMatches(t *testing.T) {
	tests := []struct{ pattern, input string }{
		{`(?:sleep|s\s*elect)`, "s elect"},
		{`a\d+bc|axyz`, "a1bc"},
		{`c(?:fs?id|ftoken)`, "cfsid"},
		{`(?:x|.22507385850720(?:07|11)e-308)`, "2.2250738585072011e-308"},
		{`n(?:clude_path|t(?:l.(?:default_locale|error_level)))`, "ntl.default_locale"},
		{`s(?:e(?:lect|t)|l?eep)`, "seep"},
	}
	for _, tc := range tests {
		if !regexp.MustCompile("(?sm)" + tc.pattern).MatchString(tc.input) {
			t.Fatalf("test case %q does not match %q without the prefilter", tc.pattern, tc.input)
		}
		op, err := newRX(plugintypes.OperatorOptions{Arguments: tc.pattern, RxPreFilterEnabled: true})
		if err != nil {
			t.Fatal(err)
		}
		tx := corazawaf.NewWAF().NewTransaction()
		if !op.Evaluate(tx, tc.input) {
			t.Errorf("prefilter rejected %q for pattern %q", tc.input, tc.pattern)
		}
	}
}

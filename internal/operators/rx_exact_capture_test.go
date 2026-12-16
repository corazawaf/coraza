// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestRxExactMatchCapture(t *testing.T) {
	tests := []struct {
		name, pattern, input string
		capture, match       bool
		want                 string // TX.0 afterwards ("" = nothing stored)
	}{
		{"literal", `^/xmlrpc\.php$`, "/xmlrpc.php", true, true, "/xmlrpc.php"},
		{"case-insensitive keeps the input", `(?i)^upload$`, "UpLoad", true, true, "UpLoad"},
		{"no capture", `^/xmlrpc\.php$`, "/xmlrpc.php", false, true, ""},
		{"no match", `^/xmlrpc\.php$`, "/other", true, false, ""},
	}
	for _, tc := range tests {
		for _, pre := range []bool{false, true} {
			op, err := newRX(plugintypes.OperatorOptions{Arguments: tc.pattern, RxPreFilterEnabled: pre})
			if err != nil {
				t.Fatal(err)
			}
			tx := corazawaf.NewWAF().NewTransaction()
			tx.Capture = tc.capture
			if got := op.Evaluate(tx, tc.input); got != tc.match {
				t.Fatalf("%s (prefilter %v): match %v, want %v", tc.name, pre, got, tc.match)
			}
			got := ""
			if v := tx.Variables().TX().Get("0"); len(v) > 0 {
				got = v[0]
			}
			if got != tc.want {
				t.Errorf("%s (prefilter %v): TX.0 = %q, want %q", tc.name, pre, got, tc.want)
			}
		}
	}
}

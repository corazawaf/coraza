// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"testing"
	"testing/fstest"

	coraza "github.com/corazawaf/coraza/v3/internal/corazawaf"
)

// A strict fs.FS refuses unclean names; glob patterns must be cleaned first.
func TestGlobIncludeUncleanPattern(t *testing.T) {
	root := fstest.MapFS{
		"rules/a.conf": {Data: []byte("SecRule ARGS \"@contains x\" \"id:1,phase:1,deny\"\n")},
	}
	for _, pattern := range []string{
		"rules/*.conf",
		"./rules/*.conf",
		"rules//*.conf",
		"rules/./*.conf",
		"rules/../rules/*.conf",
	} {
		t.Run(pattern, func(t *testing.T) {
			waf := coraza.NewWAF()
			p := NewParser(waf)
			p.SetRoot(root)
			if err := p.FromString("Include " + pattern); err != nil {
				t.Fatal(err)
			}
			if want, have := 1, waf.Rules.Count(); want != have {
				t.Errorf("unexpected number of rules, want %d, have %d", want, have)
			}
		})
	}
}

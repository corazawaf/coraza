// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"io/fs"
	"testing"

	coraza "github.com/corazawaf/coraza/v3/internal/corazawaf"
)

// A relative glob Include is looked up next to the including file when the
// root has no match, like a relative non-glob Include.
func TestGlobIncludeNextToIncludingFile(t *testing.T) {
	tests := map[string]struct {
		file  string
		rules int
	}{
		"glob matches only next to the including file": {"globsibling/main.conf", 1},
		"glob matching nowhere loads nothing":          {"globsibling/none.conf", 0},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			waf := coraza.NewWAF()
			p := NewParser(waf)
			root, err := fs.Sub(testdata, "testdata")
			if err != nil {
				t.Fatal(err)
			}
			p.SetRoot(root)
			if err := p.FromFile(tc.file); err != nil {
				t.Fatalf("unexpected error: %s", err.Error())
			}
			if got := waf.Rules.Count(); got != tc.rules {
				t.Errorf("expected %d rules, found %d", tc.rules, got)
			}
		})
	}
}

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package testing

import (
	"testing"

	"github.com/corazawaf/coraza/v3"
)

func TestDropDefaultStatus(t *testing.T) {
	tests := []struct {
		name       string
		action     string
		wantStatus int
	}{
		{"no status", "drop", 403},
		{"explicit status", "status:418,drop", 418},
		{"deny reference", "deny", 403},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(
				"SecRuleEngine On\nSecRule REQUEST_URI \"@contains /x\" \"id:1,phase:1,log," + tc.action + "\""))
			if err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction()
			defer tx.Close()
			tx.ProcessURI("/x", "GET", "HTTP/1.1")
			it := tx.ProcessRequestHeaders()
			if it == nil {
				t.Fatal("expected an interruption")
			}
			if it.Status != tc.wantStatus {
				t.Errorf("status = %d, want %d", it.Status, tc.wantStatus)
			}
		})
	}
}

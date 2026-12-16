// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"testing"

	"github.com/corazawaf/coraza/v3/types"
)

func TestAuditLogArgsFollowBodyParts(t *testing.T) {
	tests := []struct {
		name     string
		parts    string
		wantBody bool
	}{
		{"no body part", "AZ", false},
		{"headers only", "ABFHJKZ", false},
		{"part C", "ABCFHZ", true},
		{"part I", "ABIFHZ", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tx := makeTransaction(t)
			tx.AuditLogParts = types.AuditLogParts(tc.parts)
			tx.AddGetRequestArgument("q", "queryvalue")
			tx.AddPostRequestArgument("secret", "bodyvalue")
			al := tx.AuditLog()
			args := al.Transaction().Request().Args()
			if args == nil {
				t.Fatal("args missing from audit log")
			}
			if got := len(args.Get("q")); got != 1 {
				t.Errorf("query argument entries = %d, want 1", got)
			}
			got := len(args.Get("secret")) > 0
			if got != tc.wantBody {
				t.Errorf("body argument present = %v, want %v", got, tc.wantBody)
			}
			if err := tx.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

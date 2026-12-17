// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/environment"
	"github.com/corazawaf/coraza/v3/types"
)

func TestAuditLogPartCBodyBoundedByInMemoryLimit(t *testing.T) {
	if !environment.HasAccessToFS {
		t.Skip("bodies do not spill to disk without file access")
	}
	const memLimit = 1024
	tests := []struct {
		name     string
		size     int
		wantBody string
	}{
		{"below limit", 100, strings.Repeat("a", 100)},
		{"at limit", memLimit, strings.Repeat("a", memLimit)},
		{"just above limit", memLimit + 1, strings.Repeat("a", memLimit) + "... (1 bytes omitted)"},
		{"spooled", 50000, strings.Repeat("a", memLimit) + "... (48976 bytes omitted)"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			waf := NewWAF()
			waf.RequestBodyLimit = 1 << 20
			waf.SetRequestBodyInMemoryLimit(memLimit)
			tx := waf.NewTransaction()
			tx.RequestBodyAccess = true
			tx.AuditLogParts = types.AuditLogParts("ABCZ")
			if _, _, err := tx.WriteRequestBody([]byte(strings.Repeat("a", tc.size))); err != nil {
				t.Fatal(err)
			}
			got := tx.AuditLog().Transaction().Request().Body()
			if got != tc.wantBody {
				t.Errorf("part C body: got %d bytes, want %d bytes", len(got), len(tc.wantBody))
			}
			if err := tx.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

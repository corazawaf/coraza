// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazarules"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// With H before K, a rule's error line must be built once, not per matched variable.
func TestAuditLogErrorLineOncePerRule(t *testing.T) {
	for _, parts := range []string{"ABCDEFGHIJKZ", "AHKZ", "AKHZ"} {
		t.Run(parts, func(t *testing.T) {
			tx := makeTransaction(t)
			tx.AuditLogParts = types.AuditLogParts(parts)
			rule := NewRule()
			rule.ID_ = 300
			rule.Log = true
			rule.Audit = true
			var md []types.MatchData
			for i := 0; i < 100; i++ {
				md = append(md, &corazarules.MatchData{
					Variable_: variables.Args,
					Key_:      "a",
					Value_:    "x",
					Message_:  "found x",
					Data_:     "data",
				})
			}
			tx.MatchRule(rule, md)
			al := tx.AuditLog()
			if got := len(al.Messages()); got != 100 {
				t.Fatalf("messages: got %d, want 100", got)
			}
			n := 0
			for _, m := range al.Messages() {
				if m.(interface{ ErrorMessage() string }).ErrorMessage() != "" {
					n++
				}
			}
			want := 1
			if parts == "AKHZ" {
				want = 0 // H after K: existing behaviour, flag not yet set
			}
			if n != want {
				t.Fatalf("messages with an error line: got %d, want %d", n, want)
			}
			if err := tx.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

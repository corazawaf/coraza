// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"github.com/corazawaf/coraza/v3/experimental/plugins/macro"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

type expandedLener interface {
	ExpandedLen(tx plugintypes.TransactionState) int
}

// expandFitting expands m, but returns false without building the string when
// its length cannot satisfy the operator: not equal to n if exact, else above n.
func expandFitting(m macro.Macro, tx plugintypes.TransactionState, n int, exact bool) (string, bool) {
	if l, ok := m.(expandedLener); ok {
		if x := l.ExpandedLen(tx); x > n || (exact && x != n) {
			return "", false
		}
	}
	return m.Expand(tx), true
}

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import "testing"

func TestDoubleCloseDoesNotShareTransaction(t *testing.T) {
	waf := NewWAF()
	tx := waf.NewTransactionWithOptions(Options{ID: "first"})
	if err := tx.Close(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Close(); err != nil {
		t.Fatalf("second Close returned %v", err)
	}
	// sync.Pool may drop objects at random under the race detector, so look at
	// many transactions: none may be handed out twice while in flight.
	seen := map[*Transaction]bool{}
	for i := 0; i < 50; i++ {
		x := waf.NewTransactionWithOptions(Options{ID: "t"})
		if seen[x] {
			t.Fatalf("transaction %p handed out twice while still open", x)
		}
		seen[x] = true
	}
}

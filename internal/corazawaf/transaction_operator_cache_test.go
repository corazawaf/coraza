// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import "testing"

func TestOperatorCacheIsClearedOnClose(t *testing.T) {
	waf := NewWAF()
	tx := waf.NewTransaction()
	tx.OperatorCache()["k"] = 1
	if len(tx.OperatorCache()) != 1 {
		t.Fatal("expected the entry to be kept within the transaction")
	}
	if err := tx.Close(); err != nil {
		t.Fatal(err)
	}
	if len(tx.OperatorCache()) != 0 {
		t.Error("expected the cache to be empty after Close")
	}
}

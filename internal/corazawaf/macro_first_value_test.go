// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"runtime"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/macro"
)

func TestMacroKeyedExpansionDoesNotCopyAllValues(t *testing.T) {
	tx := NewWAF().NewTransaction()
	for i := 0; i < 20000; i++ {
		tx.AddRequestHeader("User-Agent", "nikto")
	}
	m, err := macro.NewMacro("UA: %{REQUEST_HEADERS.User-Agent}")
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Expand(tx); got != "UA: nikto" {
		t.Fatalf("got %q", got)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < 100; i++ {
		m.Expand(tx)
	}
	runtime.ReadMemStats(&after)
	// A per-call copy of 20,000 values would be about 32 MB over 100 calls.
	if d := after.TotalAlloc - before.TotalAlloc; d > 256<<10 {
		t.Errorf("100 expansions allocated %d bytes", d)
	}
}

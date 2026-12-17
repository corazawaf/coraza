// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package collections

import (
	"testing"

	"github.com/corazawaf/coraza/v3/internal/variables"
)

func TestCountValues(t *testing.T) {
	m := NewNamedCollection(variables.RequestHeaders)
	if got := m.CountValues("content-type"); got != 0 {
		t.Fatalf("empty: got %d", got)
	}
	m.Add("Content-Type", "a")
	m.Add("content-type", "b")
	m.Add("x", "c")
	if got, want := m.CountValues("CONTENT-TYPE"), len(m.Get("content-type")); got != want || got != 2 {
		t.Fatalf("got %d want %d", got, want)
	}
	cs := NewCaseSensitiveNamedCollection(variables.RequestHeaders)
	cs.Add("A", "1")
	if cs.CountValues("a") != 0 || cs.CountValues("A") != 1 {
		t.Fatal("case-sensitive count wrong")
	}
}

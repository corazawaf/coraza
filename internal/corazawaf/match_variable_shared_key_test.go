// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazawaf

import (
	"runtime"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazarules"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// Many matches of one long key must not each keep a copy of the key.
func TestMatchVariableLongKeyIsShared(t *testing.T) {
	tx := makeTransaction(t)
	defer tx.Close()
	key := strings.Repeat("k", 100*1024)
	const matches = 200
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := 0; i < matches; i++ {
		tx.matchVariable(&corazarules.MatchData{Variable_: variables.MultipartPartHeaders, Key_: key, Value_: "v"})
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	// 200 copies would hold 20 MiB; sharing holds about one.
	if grown := int64(after.HeapAlloc) - int64(before.HeapAlloc); grown > 2<<20 {
		t.Fatalf("heap grew by %d bytes for %d matches of a %d-byte key", grown, matches, len(key))
	}
}

// Names and values stay the same, including when the key or variable changes.
func TestMatchVariableNamesUnchanged(t *testing.T) {
	tx := makeTransaction(t)
	defer tx.Close()
	steps := []struct {
		v   variables.RuleVariable
		key string
		exp string
	}{
		{variables.Args, "a", "ARGS:a"},
		{variables.Args, "a", "ARGS:a"},
		{variables.Args, "ab", "ARGS:ab"},
		// ARGS can be selected, so an empty key still keeps the colon (pr 185).
		{variables.Args, "", "ARGS:"},
		{variables.RequestHeaders, "ab", "REQUEST_HEADERS:ab"},
		{variables.Args, "ab", "ARGS:ab"},
	}
	for _, s := range steps {
		tx.matchVariable(&corazarules.MatchData{Variable_: s.v, Key_: s.key, Value_: "v"})
		if got := tx.variables.matchedVarName.Get(); got != s.exp {
			t.Fatalf("MATCHED_VAR_NAME: got %q, want %q", got, s.exp)
		}
	}
	if got := len(tx.variables.matchedVars.Get("ARGS:a")); got != 2 {
		t.Fatalf("MATCHED_VARS ARGS:a: got %d, want 2", got)
	}
}

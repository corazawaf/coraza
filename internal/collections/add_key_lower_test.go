// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package collections

import (
	"runtime"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/types/variables"
)

func TestAddSameLongKeyDoesNotRelowerEachTime(t *testing.T) {
	key := strings.Repeat("\x80", 20000)
	m := NewMap(variables.MultipartPartHeaders)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < 500; i++ {
		m.Add(key, "v")
	}
	runtime.ReadMemStats(&after)
	// Lower-casing a 20,000 byte invalid key builds a 60 KB string: 30 MB over 500 calls.
	if d := after.TotalAlloc - before.TotalAlloc; d > 1<<20 {
		t.Errorf("500 Add calls allocated %d bytes", d)
	}
	if got := m.Get(key); len(got) != 500 {
		t.Errorf("got %d values", len(got))
	}
	m.Add("Other", "x")
	m.Add(key, "w")
	if len(m.Get("other")) != 1 || len(m.Get(key)) != 501 {
		t.Errorf("keys mixed up after alternating Add")
	}
}

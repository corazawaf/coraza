// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package collections

import (
	"testing"

	"github.com/corazawaf/coraza/v3/types/variables"
)

// walkSize recomputes the combined key+value size the slow way.
func walkSize(m *Map) int {
	n := 0
	for _, kvs := range m.data {
		for _, kv := range kvs {
			n += len(kv.key) + len(kv.value)
		}
	}
	return n
}

func TestMapTotalSizeTracksEveryMutation(t *testing.T) {
	m := NewMap(variables.ArgsGet)
	check := func(step string) {
		t.Helper()
		if want, have := walkSize(m), m.TotalSize(); want != have {
			t.Fatalf("%s: want %d, have %d", step, want, have)
		}
	}
	check("empty")
	m.Add("Alpha", "one")
	m.Add("alpha", "three")
	check("add")
	m.Set("beta", []string{"xx", "yyyy"})
	check("set new")
	m.Set("BETA", []string{"z"})
	check("set shrink, other case")
	m.Set("beta", []string{"a", "b", "c"})
	check("set grow")
	m.SetIndex("beta", 1, "longer-value")
	check("setindex replace")
	m.SetIndex("beta", 9, "appended")
	check("setindex append")
	m.SetIndex("gamma", 0, "g")
	check("setindex new")
	m.Remove("ALPHA")
	check("remove")
	m.Remove("missing")
	check("remove missing")
	m.Reset()
	check("reset")
	if m.TotalSize() != 0 {
		t.Fatalf("reset: want 0, have %d", m.TotalSize())
	}
}

func TestSizeCollectionAfterMutationsMatchesWalk(t *testing.T) {
	c1 := NewNamedCollection(variables.ArgsPost)
	c2 := NewNamedCollection(variables.ArgsGet)
	proxy := NewSizeCollection(variables.ArgsCombinedSize, c1, c2)
	c1.Add("k", "vv")
	c2.Add("kk", "v")
	c1.Set("k", []string{"abc"})
	c2.Remove("kk")
	assertValuesMatch(t, proxy.FindAll(), "4")
}

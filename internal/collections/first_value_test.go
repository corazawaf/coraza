// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package collections

import (
	"runtime"
	"strconv"
	"testing"

	"github.com/corazawaf/coraza/v3/types/variables"
)

type firstGetter interface {
	GetFirst(key string) (string, bool)
}

func TestGetFirstMatchesGet(t *testing.T) {
	m := NewMap(variables.RequestHeaders)
	m.Add("User-Agent", "a")
	m.Add("user-agent", "b")
	cs := NewCaseSensitiveKeyMap(variables.TX)
	cs.Add("K", "x")
	cs.Add("K", "y")
	named := NewNamedCollection(variables.RequestHeaders)
	named.Add("X", "1")
	names := &NamedCollectionNames{collection: named}
	m2 := NewMap(variables.ArgsGet)
	m2.Add("Q", "q1")
	m3 := NewMap(variables.ArgsPost)
	m3.Add("q", "q2")
	m3.Add("r", "r1")
	cc := NewConcatKeyed(variables.Args, m2, m3)

	cases := []struct {
		name string
		c    interface {
			Get(string) []string
		}
		keys []string
	}{
		{"map", m, []string{"User-Agent", "USER-AGENT", "missing", ""}},
		{"case sensitive", cs, []string{"K", "k"}},
		{"named", named, []string{"x", "X", "z"}},
		{"names", names, []string{"x", "X", "z"}},
		{"concat", cc, []string{"q", "Q", "r", "none"}},
	}
	for _, tc := range cases {
		fg, ok := tc.c.(firstGetter)
		if !ok {
			t.Fatalf("%s: no GetFirst", tc.name)
		}
		for _, k := range tc.keys {
			want := tc.c.Get(k)
			got, found := fg.GetFirst(k)
			if found != (len(want) > 0) || (found && got != want[0]) {
				t.Errorf("%s %q: GetFirst=(%q,%v), Get=%v", tc.name, k, got, found, want)
			}
		}
	}
}

func TestGetFirstDoesNotCopyValues(t *testing.T) {
	const n = 20000
	m := NewMap(variables.RequestHeaders)
	for i := 0; i < n; i++ {
		m.Add("User-Agent", "nikto"+strconv.Itoa(i))
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < 100; i++ {
		if v, ok := m.GetFirst("User-Agent"); !ok || v != "nikto0" {
			t.Fatalf("got %q %v", v, ok)
		}
	}
	runtime.ReadMemStats(&after)
	if d := after.TotalAlloc - before.TotalAlloc; d > 64<<10 {
		t.Errorf("100 GetFirst calls allocated %d bytes", d)
	}
}

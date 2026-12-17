// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"strings"
	"testing"
)

// strs returns every string over {a,b} up to length n.
func strs(n int) []string {
	out := []string{""}
	for l, from := 1, 0; l <= n; l++ {
		end := len(out)
		for _, p := range out[from:end] {
			if len(p) == l-1 {
				out = append(out, p+"a", p+"b")
			}
		}
		from = end
	}
	return out
}

func TestKmpContainsEqualsStdlib(t *testing.T) {
	all := strs(9)
	for _, s := range all {
		for _, sub := range all {
			if sub == "" {
				continue
			}
			if got, want := kmpContains(s, sub), strings.Contains(s, sub); got != want {
				t.Fatalf("kmpContains(%q, %q) = %v, want %v", s, sub, got, want)
			}
		}
	}
}

func TestContainsLinearEqualsStdlibAroundThreshold(t *testing.T) {
	for _, n := range []int{0, 1, shortNeedle - 1, shortNeedle, shortNeedle + 1, 2 * shortNeedle} {
		sub := strings.Repeat("ab", n)[:n]
		for _, s := range []string{"", sub, "x" + sub, sub + "x", sub[:max(0, n-1)], strings.Repeat("ab", 3*shortNeedle), "b" + strings.Repeat("ab", 2*shortNeedle) + "a"} {
			if got, want := containsLinear(s, sub), strings.Contains(s, sub); got != want {
				t.Errorf("n=%d s=%q: got %v want %v", n, s, got, want)
			}
		}
	}
}

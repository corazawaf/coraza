// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"strings"
	"testing"
	"time"
)

// A long run of one letter must not make the case-insensitive search quadratic.
// Growth is compared rather than wall time, so a slow runner (-race, coverage)
// does not fail it: 4x the input costs about 4x when linear, 16x when quadratic.
func TestContainsFoldASCIIOnlyLinearOnRuns(t *testing.T) {
	cost := func(c string, n int) time.Duration {
		s := strings.Repeat(c, n)
		best := time.Duration(1<<63 - 1)
		for range 2 {
			start := time.Now()
			if containsFoldASCIIOnly(s, "select") {
				t.Error("must not match")
			}
			best = min(best, time.Since(start))
		}
		return best
	}
	for _, c := range []string{"s", "S"} {
		small, large := cost(c, 1<<17), cost(c, 1<<19)
		if large > 10*small {
			t.Errorf("run of %q: 4x the input took %v against %v, want under 10x", c, large, small)
		}
	}
}

func TestContainsFoldASCIIOnlyEqualsReference(t *testing.T) {
	alpha := []string{"a", "A", "b"}
	hay := []string{""}
	prev := []string{""}
	for l := 1; l <= 9; l++ {
		var next []string
		for _, p := range prev {
			for _, a := range alpha {
				next = append(next, p+a)
			}
		}
		hay = append(hay, next...)
		prev = next
	}
	needles := []string{"a", "b", "ab", "ba", "aab", "aba", "abab", "bbb", "aaaa", "abba"}
	for _, n := range needles {
		for _, s := range hay {
			if got, want := containsFoldASCIIOnly(s, n), strings.Contains(strings.ToLower(s), n); got != want {
				t.Fatalf("containsFoldASCIIOnly(%q, %q) = %v, want %v", s, n, got, want)
			}
		}
	}
}

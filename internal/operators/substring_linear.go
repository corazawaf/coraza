// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import "strings"

// shortNeedle is the length up to which strings.Contains cannot be driven
// into quadratic time.
const shortNeedle = 64

// containsLinear is strings.Contains, but linear in len(s)+len(sub) for long
// needles, which the standard library searches in quadratic time on crafted input.
func containsLinear(s, sub string) bool {
	if len(sub) <= shortNeedle || len(sub) > len(s) {
		return strings.Contains(s, sub)
	}
	return kmpContains(s, sub)
}

// kmpContains is the Knuth-Morris-Pratt search; sub must not be empty.
func kmpContains(s, sub string) bool {
	fail := make([]int32, len(sub))
	for i, k := 1, int32(0); i < len(sub); i++ {
		for k > 0 && sub[i] != sub[k] {
			k = fail[k-1]
		}
		if sub[i] == sub[k] {
			k++
		}
		fail[i] = k
	}
	k := int32(0)
	for i := 0; i < len(s); i++ {
		for k > 0 && s[i] != sub[k] {
			k = fail[k-1]
		}
		if s[i] == sub[k] {
			k++
		}
		if int(k) == len(sub) {
			return true
		}
	}
	return false
}

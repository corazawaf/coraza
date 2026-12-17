// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"sync/atomic"
)

type intArgEntry struct {
	s      string
	v      int
	digits string
}

// intArg remembers the last parsed argument, so an unchanged macro result is
// not parsed (as atoi and integerDigits would) again for every value. Safe
// for concurrent use.
type intArg struct {
	last atomic.Pointer[intArgEntry]
}

func (a *intArg) parse(s string) (int, string) {
	if e := a.last.Load(); e != nil && e.s == s {
		return e.v, e.digits
	}
	v, d := atoi(s), integerDigits(s)
	a.last.Store(&intArgEntry{s: s, v: v, digits: d})
	return v, d
}

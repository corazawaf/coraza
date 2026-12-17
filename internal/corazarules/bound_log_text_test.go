// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package corazarules

import (
	"strings"
	"testing"
)

func TestBoundLogText(t *testing.T) {
	for _, n := range []int{0, 1, 279, 280} {
		s := strings.Repeat("x", n)
		if got := BoundLogText(s); got != s {
			t.Errorf("len %d changed to %d", n, len(got))
		}
	}
	long := strings.Repeat("y", 281) + "tail"
	if got := BoundLogText(long); got != long[:280] {
		t.Errorf("got %d bytes", len(got))
	}
}

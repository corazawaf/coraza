// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import "testing"

func TestNidClNoDigits(t *testing.T) {
	for _, in := range []string{"........", "abcdefgh", "--------", "        ", "ABCDEFGH"} {
		if nidCl(in) {
			t.Errorf("Valid NID CL for %q", in)
		}
	}
}

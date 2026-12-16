// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import "testing"

func TestParseActionOperatorTrailingText(t *testing.T) {
	bad := []string{
		`ARGS "@rx a" "id:1,deny" SecRule ARGS "@rx b" "id:2,deny"`,
		`ARGS "@rx a" "id:1,deny" x`,
		`ARGS "@rx a" "id:1,msg:'x'" "id:2"`,
		`ARGS "@rx a" "id:1,deny"x"`,
	}
	for _, d := range bad {
		if _, _, _, err := parseActionOperator(d); err == nil {
			t.Errorf("expected error for %q", d)
		}
	}
	good := []string{
		`ARGS "@rx a" "id:1,deny"`,
		`ARGS "@rx a" "id:1,deny"   `,
		`ARGS "@rx a" "id:1,msg:'say \"hi\"'"`,
		`ARGS "@rx a"`,
	}
	for _, d := range good {
		if _, _, _, err := parseActionOperator(d); err != nil {
			t.Errorf("unexpected error for %q: %v", d, err)
		}
	}
}

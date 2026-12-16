// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !windows && !plan9 && !coraza.disabled_operators.inspectFile

package operators

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// A value the program cannot be started with was not inspected, so the rule must match.
func TestInspectFileUnstartableValue(t *testing.T) {
	// true prints nothing, so a value it receives never matches.
	prog, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true program")
	}
	ipf, err := newInspectFile(plugintypes.OperatorOptions{Arguments: prog})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{"normal value is passed on", "hello", false},
		{"NUL byte", "a\x00b", true},
		{"value of 100 KiB is passed on", strings.Repeat("A", 100<<10), false},
		{"value over the argument limit", strings.Repeat("A", 8<<20), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ipf.Evaluate(nil, tc.value); got != tc.want {
				t.Errorf("want %v, got %v", tc.want, got)
			}
		})
	}
}

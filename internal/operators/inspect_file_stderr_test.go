// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build unix && !tinygo && !coraza.disabled_operators.inspectFile

package operators

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Only what the program writes to stdout decides; stderr is never part of the answer.
func TestInspectFileAnswerIsStdoutOnly(t *testing.T) {
	tests := []struct {
		name   string
		body   string
		expect bool
	}{
		{"stderr starts with 1, stdout rejects", "echo '1+0 records in' >&2\necho '0 FOUND'\n", true},
		{"stderr starts with 0, stdout accepts", "echo '0 warnings' >&2\necho '1 OK'\n", false},
		{"stderr only", "echo '0 FOUND' >&2\n", false},
		{"stdout rejects, stderr silent", "echo '0 FOUND'\n", true},
		{"stdout accepts, stderr silent", "echo '1 OK'\n", false},
	}
	for _, tc := range tests {
		tt := tc
		t.Run(tt.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "approver.sh")
			if err := os.WriteFile(p, []byte("#!/bin/sh\n"+tt.body), 0o700); err != nil {
				t.Fatal(err)
			}
			op := &inspectFile{path: p, timeout: 10 * time.Second}
			if have := op.Evaluate(nil, "x"); have != tt.expect {
				t.Errorf("want %v, have %v", tt.expect, have)
			}
		})
	}
}

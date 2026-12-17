// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !windows

package operators

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func TestInspectFileVerdictIgnoresExitStatus(t *testing.T) {
	for _, tc := range []struct {
		name, script string
		want         bool
	}{
		{"reject exit 0", "echo '0 FOUND'; exit 0", true},
		{"reject exit 1", "echo '0 FOUND'; exit 1", true},
		{"reject exit 2", "echo '0 ERROR'; exit 2", true},
		{"ok exit 0", "echo '1 OK'; exit 0", false},
		{"ok exit 1", "echo '1 OK'; exit 1", false},
		{"silent exit 1", "exit 1", false},
		{"silent exit 0", "exit 0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "scan.sh")
			if err := os.WriteFile(p, []byte("#!/bin/sh\n"+tc.script+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			op, err := newInspectFile(plugintypes.OperatorOptions{Arguments: p})
			if err != nil {
				t.Fatal(err)
			}
			if got := op.Evaluate(nil, "/tmp/x"); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

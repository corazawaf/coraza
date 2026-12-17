// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !coraza.disabled_operators.inspectFile && !windows

package operators

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func TestInspectFileOutputIsNotBuffered(t *testing.T) {
	const size = 16 << 20
	tests := []struct {
		name   string
		script string
		want   bool
	}{
		{"clean verdict then large output", "printf 1; head -c %d /dev/zero\n", false},
		{"match verdict then large output", "printf 0; head -c %d /dev/zero\n", true},
		{"large output on stderr", "printf 0; head -c %d /dev/zero >&2\n", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "approver.sh")
			body := "#!/bin/sh\n" + fmt.Sprintf(tc.script, size)
			if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
				t.Fatal(err)
			}
			op, err := newInspectFile(plugintypes.OperatorOptions{Arguments: path})
			if err != nil {
				t.Fatal(err)
			}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			got := op.Evaluate(nil, "x")
			runtime.ReadMemStats(&after)
			if got != tc.want {
				t.Errorf("verdict = %v, want %v", got, tc.want)
			}
			if alloc := after.TotalAlloc - before.TotalAlloc; alloc >= size {
				t.Errorf("allocated %d bytes for %d bytes of output", alloc, size)
			}
		})
	}
}

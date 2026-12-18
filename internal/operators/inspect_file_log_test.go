// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !windows && !plan9 && !coraza.disabled_operators.inspectFile

package operators

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

// A program that cannot run, or runs too long, still returns no match, but the debug log says why.
// This is not an engine profile: the profile harness reads the error log of matched rules, and
// these rules do not match, so it cannot see the debug log.
func TestInspectFileLogsFailures(t *testing.T) {
	tests := []struct {
		name    string
		script  string
		chmod   os.FileMode // applied after the load-time check passed
		timeout time.Duration
		match   bool     // the operator result
		want    []string // substrings of the debug log; nil: nothing about @inspectFile is logged
	}{
		{"execute permission dropped", "#!/bin/sh\necho 1\n", 0o644, 10 * time.Second, false,
			[]string{"@inspectFile program could not be started", "permission denied"}},
		{"shebang interpreter missing", "#!/nonexistent/interpreter\n", 0o755, 10 * time.Second, false,
			[]string{"@inspectFile program could not be started", "no such file or directory"}},
		{"timeout", "#!/bin/sh\nsleep 5\n", 0o755, 100 * time.Millisecond, false,
			[]string{"@inspectFile program timed out", `timeout="100ms"`}},
		{"match is not logged", "#!/bin/sh\necho 0\n", 0o755, 10 * time.Second, true, nil},
		{"non-zero exit is not logged", "#!/bin/sh\nexit 3\n", 0o755, 10 * time.Second, false, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			prog := filepath.Join(t.TempDir(), "scan.sh")
			if err := os.WriteFile(prog, []byte(tc.script), 0o755); err != nil {
				t.Fatal(err)
			}
			op, err := newInspectFile(plugintypes.OperatorOptions{Arguments: prog})
			if err != nil {
				t.Fatal(err)
			}
			op.(*inspectFile).timeout = tc.timeout
			if err := os.Chmod(prog, tc.chmod); err != nil {
				t.Fatal(err)
			}

			var logs bytes.Buffer
			waf := corazawaf.NewWAF()
			waf.SetDebugLogOutput(&logs)
			if err := waf.SetDebugLogLevel(debuglog.LevelDebug); err != nil {
				t.Fatal(err)
			}
			tx := waf.NewTransaction()
			tx.Variables().Rule().Set("id", []string{"1923"})
			logs.Reset()

			if got := op.Evaluate(tx, "value"); got != tc.match {
				t.Errorf("want match %v, got %v", tc.match, got)
			}
			out := logs.String()
			if tc.want == nil {
				if strings.Contains(out, "@inspectFile") {
					t.Errorf("unexpected log: %s", out)
				}
				return
			}
			for _, w := range append(tc.want, `program="`+prog+`"`, `rule_id="1923"`) {
				if !strings.Contains(out, w) {
					t.Errorf("log lacks %q: %s", w, out)
				}
			}
		})
	}
}

// A caller without a transaction (the tests of other operators pass nil) must not panic on a failure.
func TestInspectFileFailureWithoutTransaction(t *testing.T) {
	op := &inspectFile{path: "/nonexistent/scan.sh", timeout: time.Second}
	if op.Evaluate(nil, "value") {
		t.Error("want no match, got a match")
	}
}

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !coraza.disabled_operators.inspectFile

package operators

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func TestInspectFileRefusesUnusableArguments(t *testing.T) {
	for _, arg := range []string{"", "/tmp/waf/scripts/reject.lua", "scripts/Reject.LUA"} {
		if _, err := newInspectFile(plugintypes.OperatorOptions{Arguments: arg}); err == nil {
			t.Errorf("argument %q: expected a load error", arg)
		}
	}
}

func TestInspectFileRefusesProgramThatCannotRun(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("execute permission is not a file mode on Windows")
	}
	dir := t.TempDir()
	noExec := filepath.Join(dir, "noexec.sh")
	if err := os.WriteFile(noExec, []byte("#!/bin/sh\necho 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		path string
	}{
		{"missing program", filepath.Join(dir, "nonexistent", "approver.sh")},
		{"directory", dir},
		{"file without execute permission", noExec},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := newInspectFile(plugintypes.OperatorOptions{Arguments: tc.path}); err == nil {
				t.Errorf("program %q: expected a load error", tc.path)
			}
		})
	}
}

func TestInspectFileResolvesRelativePath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell approver")
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "scripts"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\necho 0\n"
	if err := os.WriteFile(filepath.Join(dir, "scripts", "approve.sh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	op, err := newInspectFile(plugintypes.OperatorOptions{
		Arguments: "scripts/approve.sh",
		Path:      []string{dir},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !op.Evaluate(nil, "/x") {
		t.Error("the script in the config directory was not run")
	}
}

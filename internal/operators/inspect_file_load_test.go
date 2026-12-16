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

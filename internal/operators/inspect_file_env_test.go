// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo && !windows

package operators

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

// A program started by inspectFile sees the variables set with setenv.
func TestInspectFileSeesSetenv(t *testing.T) {
	script := filepath.Join(t.TempDir(), "check.sh")
	body := "#!/bin/sh\nif [ \"$ZZ_INSPECT_ENV\" = \"bad\" ]; then echo 0; else echo 1; fi\n"
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	op, err := newInspectFile(plugintypes.OperatorOptions{Arguments: script})
	if err != nil {
		t.Fatal(err)
	}
	tx := corazawaf.NewWAF().NewTransaction()
	if op.Evaluate(tx, "x") {
		t.Fatal("matched before the variable was set")
	}
	tx.Variables().Env().Set("ZZ_INSPECT_ENV", []string{"bad"})
	if !op.Evaluate(tx, "x") {
		t.Fatal("the program did not see the variable")
	}
}

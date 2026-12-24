// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package actions

import (
	"os"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestSetenvEvaluate(t *testing.T) {
	const key = "CORAZA_TEST_SETENV_KEY"
	a := setenv()
	if err := a.Init(nil, key+"=value"); err != nil {
		t.Fatal(err)
	}
	tx := corazawaf.NewWAF().NewTransaction()
	a.Evaluate(md{}, tx)
	if got := tx.Variables().Env().Get(key); len(got) != 1 || got[0] != "value" {
		t.Errorf("expected ENV to hold the value, got %v", got)
	}
	if v, ok := os.LookupEnv(key); ok {
		os.Unsetenv(key)
		t.Errorf("process environment must not be modified, got %q", v)
	}
}

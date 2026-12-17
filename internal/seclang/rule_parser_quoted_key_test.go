// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

// The keys a quoted target selects are covered by testing/engine/variable_key_quoted.go;
// this only checks the parse error, which a profile cannot express.
func TestQuotedPlainKeyUnterminated(t *testing.T) {
	rp := RuleParser{rule: corazawaf.NewRule()}
	if err := rp.ParseVariables("ARGS:'a"); err == nil {
		t.Error("unterminated quote must still be refused")
	}
}

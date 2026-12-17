// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package seclang

import (
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

func TestChainedRuleFlowActionRejected(t *testing.T) {
	for _, act := range []string{"skip:1", "skipAfter:END", "setvar:tx.a=1,skip:1", "chain,skipAfter:END"} {
		t.Run(act, func(t *testing.T) {
			p := NewParser(corazawaf.NewWAF())
			err := p.FromString(`SecRule REQUEST_URI "abc" "id:100,phase:2,pass,chain"
SecRule REQUEST_URI "def" "` + act + `"`)
			if err == nil {
				t.Fatalf("expected error for %q on a chain member", act)
			}
			if !strings.Contains(err.Error(), "skip and skipAfter can only be specified in the chain starter rule") {
				t.Errorf("wrong error: %s", err)
			}
		})
	}
}

func TestChainedRuleFlowActionAllowedOnStarterAndChain(t *testing.T) {
	for _, rules := range []string{
		`SecRule REQUEST_URI "abc" "id:100,phase:2,pass,skip:1,chain"
SecRule REQUEST_URI "def" "setvar:tx.a=1"`,
		`SecRule REQUEST_URI "abc" "id:100,phase:2,pass,skipAfter:END,chain"
SecRule REQUEST_URI "def" "chain"
SecRule REQUEST_URI "ghi" ""`,
	} {
		if err := NewParser(corazawaf.NewWAF()).FromString(rules); err != nil {
			t.Errorf("unexpected error: %v", err)
		}
	}
}

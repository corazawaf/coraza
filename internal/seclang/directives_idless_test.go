// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// Rules without an id are refused by coraza.rule.mandatory_rule_id_check.
//go:build !coraza.rule.mandatory_rule_id_check

package seclang

import (
	"testing"

	"github.com/corazawaf/coraza/v3/internal/corazawaf"
)

// Rules without an id all have the id 0, and an update of a single id changes the first of
// them, so only the phase of that one counts.
func TestSecRuleUpdateActionByIDPhaseOfRulesWithoutID(t *testing.T) {
	for opts, wantErr := range map[string]bool{
		`0 "phase:1,msg:'new'"`:   false,
		`0-0 "phase:1,msg:'new'"`: false,
		`0 "phase:2,msg:'new'"`:   true,
	} {
		t.Run(opts, func(t *testing.T) {
			waf := corazawaf.NewWAF()
			if err := NewParser(waf).FromString(`
				SecRule REQUEST_HEADERS:a "@rx x" "phase:1,pass"
				SecRule ARGS:b "@rx x" "phase:2,pass"
			`); err != nil {
				t.Fatal(err)
			}
			if err := directiveSecRuleUpdateActionByID(&DirectiveOptions{WAF: waf, Opts: opts}); (err != nil) != wantErr {
				t.Errorf("want error %t, got %v", wantErr, err)
			}
		})
	}
}

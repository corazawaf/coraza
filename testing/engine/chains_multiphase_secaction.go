// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build coraza.rule.multiphase_evaluation

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Test that a chain with a SecAction link applies its relative setvar once",
		Enabled:     true,
		Name:        "chains_multiphase_secaction.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "chained_secaction_counts_once",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/test",
							Headers: map[string]string{"X-Partner": "acme"},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{7001, 7010, 7020},
							NonTriggeredRules: []int{7099},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REQUEST_HEADERS:X-Partner "@streq acme" "id:7001, phase:2, pass, log, chain"
	SecAction "setvar:'tx.last=+1'"
SecRule REQUEST_HEADERS:X-Partner "@streq acme" "id:7002, phase:2, pass, chain"
	SecAction "setvar:'tx.mid=+1', chain"
	SecRule REQUEST_URI "/test" "t:none"
SecRule TX:last "@eq 1" "id:7010, phase:2, pass, log"
SecRule TX:mid "@eq 1" "id:7020, phase:2, pass, log"
SecRule TX:last|TX:mid "@gt 1" "id:7099, phase:2, pass, log"
`,
})

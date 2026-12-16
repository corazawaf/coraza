// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build coraza.rule.multiphase_evaluation

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza contributors",
		Description: "A chain evaluated again in a later phase keeps the value set by its last rule in multiphase evaluation",
		Enabled:     true,
		Name:        "chains_multiphase_repeated_actions.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "chains_repeated_actions",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/admin/users",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{100, 101, 200, 201},
						},
					},
				},
			},
		},
	},
	// Both chains are ready in phase 1 and declared for phase 2, so they run in both phases.
	// The last rule of each chain sets the flag to 1; the rule after the chain must see 1.
	Rules: `
SecRule REQUEST_URI "@beginsWith /admin" "id:100, phase:2, pass, log, setvar:'tx.flag_two=0', chain"
	SecRule REQUEST_METHOD "@streq GET" "setvar:'tx.flag_two=1'"
SecRule TX:flag_two "@eq 1" "id:101, phase:2, pass, log"

SecRule REQUEST_URI "@beginsWith /admin" "id:200, phase:2, pass, log, setvar:'tx.flag_three=0', chain"
	SecRule REQUEST_METHOD "@streq GET" "setvar:'tx.flag_three=0', chain"
		SecRule REQUEST_URI "@endsWith users" "setvar:'tx.flag_three=1'"
SecRule TX:flag_three "@eq 1" "id:201, phase:2, pass, log"
`,
})

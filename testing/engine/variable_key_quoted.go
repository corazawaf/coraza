// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "a single-quoted plain variable key selects the unquoted name",
		Enabled:     true,
		Name:        "variable_key_quoted.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "quoted key matches the argument",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?Password=attack", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{835},
						Interruption:   &profile.ExpectedInterruption{RuleID: 835, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "quoted key followed by another target matches",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?Token=attack", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{836},
						Interruption:   &profile.ExpectedInterruption{RuleID: 836, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "other argument is not matched",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?other=attack", Method: "GET"},
					Output: profile.ExpectedOutput{
						NonTriggeredRules: []int{835, 836},
					},
				},
			}},
		},
	},
	Rules: `
SecRule ARGS:'Password' "@contains attack" "id:835,phase:2,deny,status:403,log"
SecRule ARGS:'Token'|ARGS:'unused' "@contains attack" "id:836,phase:2,deny,status:403,log"
`,
})

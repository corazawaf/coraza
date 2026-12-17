// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "@rx \\s matches the vertical tab like PCRE",
		Enabled:     true,
		Name:        "rx_space_class.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "space is matched",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?q=sleep%20(5)", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{821},
						Interruption:   &profile.ExpectedInterruption{RuleID: 821, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "vertical tab is matched",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?q=sleep%0b(5)", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{821},
						Interruption:   &profile.ExpectedInterruption{RuleID: 821, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "other input is not matched",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?q=sleepx(5)", Method: "GET"},
					Output: profile.ExpectedOutput{
						NonTriggeredRules: []int{821},
					},
				},
			}},
		},
	},
	Rules: `
SecRule ARGS:q "@rx sleep\s*\(" "id:821,phase:1,log,deny,status:403"
`,
})

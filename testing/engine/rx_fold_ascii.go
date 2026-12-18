// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "@rx (?i) folds only ASCII letters like PCRE",
		Enabled:     true,
		Name:        "rx_fold_ascii.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "Kelvin sign is not a letter",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?q=%E2%84%AA", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{822},
						Interruption:   &profile.ExpectedInterruption{RuleID: 822, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "Kelvin sign inside text is not a letter",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?q=%E2%84%AAx", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{822},
						Interruption:   &profile.ExpectedInterruption{RuleID: 822, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "letter is allowed",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?q=k", Method: "GET"},
					Output: profile.ExpectedOutput{
						NonTriggeredRules: []int{822},
					},
				},
			}},
		},
	},
	Rules: `
SecRule ARGS:q "@rx (?i)[^a-z0-9_]" "id:822,phase:1,log,deny,status:403"
`,
})

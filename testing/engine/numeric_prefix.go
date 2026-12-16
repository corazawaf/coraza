// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "numeric operators read the leading number of a value",
		Enabled:     true,
		Name:        "numeric_prefix.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "plain number is denied",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?count=5000", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{818},
						Interruption:   &profile.ExpectedInterruption{RuleID: 818, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "trailing text does not hide the number",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?count=5000abc", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{818},
						Interruption:   &profile.ExpectedInterruption{RuleID: 818, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "leading space does not hide the number",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?count=%205000", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{818},
						Interruption:   &profile.ExpectedInterruption{RuleID: 818, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "decimal point does not hide the number",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?count=5000.0", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{818},
						Interruption:   &profile.ExpectedInterruption{RuleID: 818, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "small number is not denied",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?count=50abc", Method: "GET"},
					Output: profile.ExpectedOutput{
						NonTriggeredRules: []int{818},
					},
				},
			}},
		},
	},
	Rules: `
SecRule ARGS:count "@gt 100" "id:818,phase:1,log,deny,status:403"
`,
})

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "@rx with a byte escape lets . cross a newline",
		Enabled:     true,
		Name:        "rx_binary_flags.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "one line is matched",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?q=hello%20world", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{824},
						Interruption:   &profile.ExpectedInterruption{RuleID: 824, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "newline between the parts is matched",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?q=hello%0aworld", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{824},
						Interruption:   &profile.ExpectedInterruption{RuleID: 824, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "other input is not matched",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?q=hello", Method: "GET"},
					Output: profile.ExpectedOutput{
						NonTriggeredRules: []int{824},
					},
				},
			}},
		},
	},
	Rules: `
SecRule ARGS:q "@rx hello.*world[\xa0]?" "id:824,phase:1,log,deny,status:403"
`,
})

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "an apostrophe inside an action value does not swallow the actions after it",
		Enabled:     true,
		Name:        "actions_apostrophe.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "apostrophe in an unquoted tag",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?a=x", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{819},
						Interruption:   &profile.ExpectedInterruption{RuleID: 819, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "stray apostrophe in a quoted msg",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?b=x", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{820},
						Interruption:   &profile.ExpectedInterruption{RuleID: 820, Action: "deny", Status: 403},
					},
				},
			}},
		},
	},
	Rules: `
SecRule ARGS:a "@streq x" "id:819,phase:1,log,tag:O'Reilly,deny,status:403"
SecRule ARGS:b "@streq x" "id:820,phase:1,log,msg:'the user's input',deny,status:403"
`,
})

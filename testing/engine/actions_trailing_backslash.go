// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "an action value ending in a backslash does not swallow the actions after it",
		Enabled:     true,
		Name:        "actions_trailing_backslash.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "quoted msg ending in backslashes",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/?a=x",
							Method: "GET",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{814},
							Interruption:   &profile.ExpectedInterruption{RuleID: 814, Action: "deny", Status: 403},
						},
					},
				},
			},
		},
		{
			Title: "unquoted setvar ending in a backslash",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/?b=x",
							Method: "GET",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{815},
							Interruption:   &profile.ExpectedInterruption{RuleID: 815, Action: "deny", Status: 403},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule ARGS:a "@streq x" "id:814,phase:1,log,msg:'Read from C:\\Windows\\',deny,status:403"
SecRule ARGS:b "@streq x" "id:815,phase:1,log,setvar:tx.drive=C:\\,deny,status:403"
`,
})

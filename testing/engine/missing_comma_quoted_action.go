// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Test that an action after a quoted value without a comma is not folded into it",
		Enabled:     true,
		Name:        "missing_comma_quoted_action.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "missing_comma_quoted_action",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/?nocomma=1",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{7301},
							Interruption: &profile.ExpectedInterruption{
								Status: 403,
								RuleID: 7301,
								Action: "deny",
							},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule ARGS:nocomma "@eq 1" "id:7301,phase:1,log,msg:'no comma' deny,status:403"
`,
})

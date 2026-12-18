// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "@restpath matches the path as a router does: escapes in literals and values are decoded",
		Enabled:     true,
		Name:        "restpath_encoded.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "encoded literal segment still reaches the rule on ARGS_PATH",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/api/%75sers/1'OR'1'='1", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{837},
						Interruption:   &profile.ExpectedInterruption{RuleID: 837, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "encoded payload in the parameter is decoded",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/files/%3C%3Fphp%20echo", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{838},
						Interruption:   &profile.ExpectedInterruption{RuleID: 838, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "numeric id is allowed",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/api/%75sers/12", Method: "GET"},
					Output: profile.ExpectedOutput{
						NonTriggeredRules: []int{837, 838},
					},
				},
			}},
		},
	},
	Rules: `
SecRule REQUEST_URI "@restpath /api/users/{userId}" "id:830,phase:1,pass,nolog"
SecRule ARGS_PATH:userId "!@rx ^[0-9]+$" "id:837,phase:1,deny,status:403,log"
SecRule REQUEST_URI "@restpath /files/{name}" "id:831,phase:1,pass,nolog"
SecRule ARGS_PATH:name "@contains <?php" "id:838,phase:1,deny,status:403,log"
`,
})

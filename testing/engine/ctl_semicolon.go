// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "corazawaf",
		Description: "ctl:ruleRemoveByMsg and ctl:ruleRemoveByTag keep a semicolon in their value",
		Enabled:     true,
		Name:        "ctl_semicolon.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "ruleRemoveByMsg message with a semicolon",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/msg-semicolon?q=attack",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{6001, 6003},
							NonTriggeredRules: []int{6002},
						},
					},
				},
			},
		},
		{
			Title: "ruleRemoveByTag tag with a semicolon",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/tag-semicolon?q=attack",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{6011, 6013},
							NonTriggeredRules: []int{6012},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRuleEngine On
SecRule REQUEST_URI "@beginsWith /msg-semicolon" "id:6001,phase:1,pass,log,ctl:ruleRemoveByMsg=noisy; detail"
SecRule ARGS_GET "@rx attack" "id:6002,phase:1,log,msg:'noisy; detail'"
SecRule ARGS_GET "@rx attack" "id:6003,phase:1,log,msg:'noisy'"

SecRule REQUEST_URI "@beginsWith /tag-semicolon" "id:6011,phase:1,pass,log,ctl:ruleRemoveByTag=app/search; length"
SecRule ARGS_GET "@rx attack" "id:6012,phase:1,log,tag:'app/search; length'"
SecRule ARGS_GET "@rx attack" "id:6013,phase:1,log,tag:'app/search'"
`,
})

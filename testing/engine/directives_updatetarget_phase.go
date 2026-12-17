// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import "github.com/corazawaf/coraza/v3/testing/profile"

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Targets added by SecRuleUpdateTarget directives are evaluated with any phase mode",
		Enabled:     true,
		Name:        "SecRuleUpdateTargetPhase.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "SecRuleUpdateTargetPhase",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/index.php",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/x-www-form-urlencoded",
								"Cookie":       "cookie=zzz",
							},
							Data: "a=b",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{6101, 6102},
							NonTriggeredRules: []int{6103},
						},
					},
				},
			},
		},
	},
	Rules: `
	# REQUEST_COOKIES is added to rules whose variables are all phase 2, both should trigger
	SecRule ARGS_POST "@rx zzz" "id:6101,phase:2,log"
	SecRuleUpdateTargetById 6101 "REQUEST_COOKIES"
	SecRule ARGS_POST "@rx zzz" "id:6102,phase:2,log,tag:tag-phase"
	SecRuleUpdateTargetByTag tag-phase "REQUEST_COOKIES"
	# no target added, should not trigger
	SecRule ARGS_POST "@rx zzz" "id:6103,phase:2,log"
`,
})

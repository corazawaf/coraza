// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "contributors",
		Description: "Rules on ARGS_PATH read it in their own phase when a later rule fills it",
		Enabled:     true,
		Name:        "multiphase_args_path.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "argsPathFilledInPhase2",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/users/abc",
							Method:  "POST",
							Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
							Data:    "_method=delete",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{510, 520},
							Interruption: &profile.ExpectedInterruption{
								Status: 403,
								Data:   "",
								RuleID: 520,
								Action: "deny",
							},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/users/42",
							Method:  "POST",
							Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
							Data:    "_method=delete",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{510},
							NonTriggeredRules: []int{520},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On

SecRule ARGS_POST:_method "@streq delete" "id:510,phase:2,pass,log,chain"
    SecRule REQUEST_FILENAME "@restpath /users/{user}"

SecRule ARGS_PATH:user "!@rx ^[0-9]+$" "id:520,phase:2,deny,status:403,log"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "contributors",
		Description: "Rules on ENV read it in their own phase when it is set in phase 2",
		Enabled:     true,
		Name:        "multiphase_env.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "envSetInPhase2",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{3, 4},
						},
					},
				},
			},
		},
	},
	Rules: `
SecAction "id:3, phase:2, setenv:test2=456, log"
SecRule ENV:test2 "@eq 456" "id:4, phase:2, log"
`,
})

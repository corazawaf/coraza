// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "ctl ruleRemoveTarget with an empty key removes only the nameless variable",
		Enabled:     true,
		Name:        "ctl_empty_key.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "ruleRemoveTargetById empty key",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/empty-key?=attack&id=1",
						},
						Output: profile.ExpectedOutput{
							// The nameless argument is excluded from rule 811.
							TriggeredRules:    []int{810},
							NonTriggeredRules: []int{811},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/empty-key?id=attack",
						},
						Output: profile.ExpectedOutput{
							// A named argument is still inspected.
							TriggeredRules: []int{810, 811},
						},
					},
				},
			},
		},
		{
			Title: "ruleRemoveTargetById no key removes the collection",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/whole?id=attack",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{820},
							NonTriggeredRules: []int{821},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRuleEngine On
SecRule REQUEST_URI "@beginsWith /empty-key" "id:810,phase:1,pass,log,ctl:ruleRemoveTargetById=811;ARGS:"
SecRule ARGS "@rx attack" "id:811,phase:1,log"
SecRule REQUEST_URI "@beginsWith /whole" "id:820,phase:1,pass,log,ctl:ruleRemoveTargetById=821;ARGS"
SecRule ARGS "@rx attack" "id:821,phase:1,log"
`,
})

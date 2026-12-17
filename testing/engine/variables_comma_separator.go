// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

// A comma between rule targets separates them, like a pipe does.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "A comma separates rule targets",
		Enabled:     true,
		Name:        "variables_comma_separator.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "variables_comma_separator",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?user=attack"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{940},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?comment=attack"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{940},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?other=attack"},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{940},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?skip1=evil"},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{941},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?skip2=evil"},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{941},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?x=evil"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{941},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?u2=mix"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{942},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?other=mix"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{942},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?zzz=mix"},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{942},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule ARGS:user,ARGS:comment "@contains attack" "id:940,phase:2,log,pass"
SecRule ARGS|!ARGS:skip1,!ARGS:skip2 "@contains evil" "id:941,phase:2,log,pass"
SecRule ARGS:other|ARGS:u1,ARGS:u2 "@contains mix" "id:942,phase:2,log,pass"
`,
})

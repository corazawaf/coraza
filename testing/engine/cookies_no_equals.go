// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "A cookie pair without an equals sign is also inspected as a value",
		Enabled:     true,
		Name:        "cookies_no_equals.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "bare cookie pair reaches REQUEST_COOKIES values",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/",
							Method:  "GET",
							Headers: map[string]string{"Cookie": "theme=dark; {{payload}}"},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{7001},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/",
							Method:  "GET",
							Headers: map[string]string{"Cookie": "theme=dark; lang={{payload}}"},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{7001},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REQUEST_COOKIES "@contains {{" "id:7001,phase:1,log"
`,
})

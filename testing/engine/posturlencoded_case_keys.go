// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Urlencoded keys that differ only by case do not hide each other's values",
		Enabled:     true,
		Name:        "posturlencoded_case_keys.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "payload followed by case variants of its name",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/x-www-form-urlencoded",
							},
							Data: "abc=evil&Abc=x&aBc=x&abC=x&ABc=x&AbC=x&aBC=x&ABC=x",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{809},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule ARGS_POST "evil" "id:809,phase:2,pass,log"
`,
})

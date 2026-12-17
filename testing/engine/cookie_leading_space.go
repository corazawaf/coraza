// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Cookie value keeps a leading space as sent",
		Enabled:     true,
		Name:        "cookie_leading_space.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "leading space in cookie value is inspectable",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/",
							Headers: map[string]string{"Cookie": "theme= onload=1"},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{911001},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REQUEST_COOKIES:theme "@rx ^ onload" "id:911001, phase:1, log, pass"
`,
})

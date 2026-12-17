// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "corazawaf",
		Description: "REQUEST_URI keeps the target as received",
		Enabled:     true,
		Name:        "request_uri_as_received.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "request_uri_as_received",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/a%2Fb/^?c=%2F",
							Method: "GET",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								7101,
							},
							NonTriggeredRules: []int{
								7102,
							},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REQUEST_URI "@streq /a%2Fb/^?c=%2F" "id:7101,phase:1,log,pass,t:none"
SecRule REQUEST_URI "@contains %5E" "id:7102,phase:1,log,pass,t:none"
`,
})

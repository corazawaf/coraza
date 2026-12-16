// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "A JSON member name written with the long s or the Kelvin sign is also reachable under its ASCII spelling",
		Enabled:     true,
		Name:        "json_long_s.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "long s in a member name",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/json",
							},
							Data: `{"name": "eve", "i\u017f_admin": true}`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{100, 4001},
							NonTriggeredRules: []int{200002},
						},
					},
				},
			},
		},
		{
			Title: "Kelvin sign in a member name",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/json",
							},
							Data: `{"to\u212aen": "x"}`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{100, 4002},
						},
					},
				},
			},
		},
		{
			Title: "plain name is unchanged",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/json",
							},
							Data: `{"name": "eve", "is_admin": true}`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{100, 4001},
							NonTriggeredRules: []int{4003},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:content-type "application/json" "id:100, phase:1, pass, log, ctl:requestBodyProcessor=JSON"
SecRule &ARGS:json.is_admin "@gt 0" "id:4001, phase:2, log, block"
SecRule ARGS:json.token "@streq x" "id:4002, phase:2, log, block"
SecRule &ARGS:json.is_admin "@gt 1" "id:4003, phase:2, log, block"
`,
})

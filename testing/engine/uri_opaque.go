// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Opaque request targets are flagged and expose a path",
		Enabled:     true,
		Name:        "uri_opaque_target.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "uri_opaque_target",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "x:http://shop.example/.git/c%6fnfig?a=b",
							Method: "GET",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{200101, 200102},
							Interruption:   &profile.ExpectedInterruption{RuleID: 200101, Action: "deny", Status: 400},
						},
					},
				},
			},
		},
		{
			Title: "uri_connect_authority_form",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "shop.example:443",
							Method: "CONNECT",
						},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{200101, 200102},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRuleEngine On
SecRule REQUEST_FILENAME "@endsWith .git/config" "id:200102,phase:1,pass"
SecRule URI_PARSE_ERROR "@eq 1" "id:200101,phase:1,deny,status:400"
`,
})

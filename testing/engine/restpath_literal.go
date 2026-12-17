// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "@restpath reads the text outside placeholders literally",
		Enabled:     true,
		Name:        "restpath_literal.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "template with a dollar sign matches and fills ARGS_PATH",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/fhir/Patient/1%27OR%271/$everything", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{828, 829},
						Interruption:   &profile.ExpectedInterruption{RuleID: 829, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "a valid id is let through",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/fhir/Patient/1/$everything", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules:    []int{828},
						NonTriggeredRules: []int{829},
					},
				},
			}},
		},
	},
	Rules: `
SecRule REQUEST_URI "@restpath /fhir/Patient/{id}/$everything" "id:828,phase:1,pass,log"
SecRule ARGS_PATH:id "!@rx ^[A-Za-z0-9.-]{1,64}$" "id:829,phase:1,deny,status:403,log"
`,
})

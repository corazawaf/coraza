// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "@detectXSS stores the input in TX:0 under capture",
		Enabled:     true,
		Name:        "detect_xss_capture.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "chained rule on TX:0 sees the payload",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?comment=%3Cscript%3Ealert(1)%3C/script%3E", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{833},
						Interruption:   &profile.ExpectedInterruption{RuleID: 833, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "harmless value is not denied",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?comment=hello", Method: "GET"},
					Output: profile.ExpectedOutput{
						NonTriggeredRules: []int{833},
					},
				},
			}},
		},
	},
	Rules: `
SecRule ARGS:comment "@detectXSS" "id:833,phase:2,deny,status:403,log,capture,chain"
    SecRule TX:0 "@rx (?i)<script" ""
`,
})

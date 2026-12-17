// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "@rx prefilter does not reject a factored branch that starts with an optional node",
		Enabled:     true,
		Name:        "rx_prefilter_factored.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "optional node after the factored prefix still matches",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?a=s%20elect", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{832},
						Interruption:   &profile.ExpectedInterruption{RuleID: 832, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "unrelated value is not denied",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?a=other", Method: "GET"},
					Output: profile.ExpectedOutput{
						NonTriggeredRules: []int{832},
					},
				},
			}},
		},
	},
	Rules: `
SecRxPreFilter On
SecRule ARGS "@rx (?:sleep|s\s*elect)" "id:832,phase:1,deny,status:403,log"
`,
})

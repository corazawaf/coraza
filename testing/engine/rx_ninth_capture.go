// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "@rx stores the ninth capture group in TX:9",
		Enabled:     true,
		Name:        "rx_ninth_capture.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "chained rule sees the ninth group",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?token=a-b-c-d-e-f-g-h-admin", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{841},
					},
				},
			}},
		},
		{
			Title: "other ninth group does not match",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?token=a-b-c-d-e-f-g-h-user", Method: "GET"},
					Output: profile.ExpectedOutput{
						NonTriggeredRules: []int{841},
					},
				},
			}},
		},
	},
	Rules: `
SecRuleEngine On
SecRule ARGS:token "@rx ^([a-z])-([a-z])-([a-z])-([a-z])-([a-z])-([a-z])-([a-z])-([a-z])-([a-z]+)$" "id:841,phase:2,capture,pass,log,chain"
  SecRule TX:9 "@streq admin" ""
`,
})

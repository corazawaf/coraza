// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "@rx expands macros in its pattern",
		Enabled:     true,
		Name:        "rx_macro.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "a member of the macro list is denied",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/", Method: "GET", Headers: map[string]string{"User-Agent": "sqlmap/1.8"}},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{831},
						Interruption:   &profile.ExpectedInterruption{RuleID: 831, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "another agent is not denied",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/", Method: "GET", Headers: map[string]string{"User-Agent": "curl/8"}},
					Output: profile.ExpectedOutput{
						NonTriggeredRules: []int{831},
					},
				},
			}},
		},
	},
	Rules: `
SecAction "id:830,phase:1,pass,nolog,setvar:'tx.blocked_agents=sqlmap|nikto|masscan'"
SecRule REQUEST_HEADERS:User-Agent "@rx %{tx.blocked_agents}" "id:831,phase:1,t:lowercase,deny,status:403,log"
`,
})

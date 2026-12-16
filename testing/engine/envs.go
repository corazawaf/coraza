// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "jptosso",
		Description: "Test if the env work",
		Enabled:     true,
		Name:        "direcenvstives.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "envs",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{1, 2},
						},
					},
				},
			},
		},
	},
	Rules: `
SecAction "id:1, phase:1, setenv:test=123, log"
SecRule ENV:test "@eq 123" "id:2, phase:1, log"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "jptosso",
		Description: "Test that macros in the setenv name are expanded",
		Enabled:     true,
		Name:        "envsmacroname.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "setenv name macro",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/?admin=1",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{3, 4},
							NonTriggeredRules: []int{5},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule ARGS_NAMES "@rx ^(?:admin|debug)$" "id:3, phase:1, log, setenv:seen_%{MATCHED_VAR}=1"
SecRule ENV:seen_admin "@eq 1" "id:4, phase:1, log"
SecRule ENV:seen_debug "@eq 1" "id:5, phase:1, log"
`,
})

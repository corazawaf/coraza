// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import "github.com/corazawaf/coraza/v3/testing/profile"

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Exclusions apply to the variable the rule is written with",
		Enabled:     true,
		Name:        "args_exclusion_written_variable.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "exclusion of ARGS leaves ARGS_GET rules alone",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/a?q=xx",
						},
						Output: profile.ExpectedOutput{
							// 802 is written with ARGS and is excluded; 801 and 811 to 813 keep matching.
							TriggeredRules:    []int{800, 801, 811, 812, 813},
							NonTriggeredRules: []int{802},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRuleEngine On
SecRule REQUEST_URI "@beginsWith /a" "id:800,phase:1,pass,log,ctl:ruleRemoveTargetById=801;ARGS:q,ctl:ruleRemoveTargetById=802;ARGS:q"
SecRule ARGS_GET:q "@rx xx" "id:801,phase:1,pass,log"
SecRule ARGS:q "@rx xx" "id:802,phase:1,pass,log"
SecRule ARGS:q "@rx xx" "id:811,phase:1,pass,log"
SecRuleUpdateTargetById 811 "!ARGS_NAMES:q"
SecRule ARGS_GET:q "@rx xx" "id:812,phase:1,pass,log"
SecRuleUpdateTargetById 812 "!ARGS:q"
SecRule ARGS_NAMES "@rx ^q$" "id:813,phase:1,pass,log"
SecRuleUpdateTargetById 813 "!ARGS:q"
`,
})

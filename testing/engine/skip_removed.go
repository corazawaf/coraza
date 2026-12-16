// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "A rule removed by ctl still counts for skip",
		Enabled:     true,
		Name:        "skip_removed.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "skip with removed rule",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/skip_only",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{61, 63},
							NonTriggeredRules: []int{60, 62},
							Interruption: &profile.ExpectedInterruption{
								Status: 403,
								Data:   "",
								RuleID: 63,
								Action: "deny",
							},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/skip_and_remove",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{60, 61, 63},
							NonTriggeredRules: []int{62},
							Interruption: &profile.ExpectedInterruption{
								Status: 403,
								Data:   "",
								RuleID: 63,
								Action: "deny",
							},
						},
					},
				},
			},
		},
	},
	Rules: `
SecDebugLogLevel 5

# Rule 62 is removed by rule 60 and still uses up the skip of rule 61, so rule 63 runs.
SecRule REQUEST_URI "/skip_and_remove" "id:60, phase:1, pass, log, ctl:ruleRemoveById=62"
SecRule REQUEST_URI "/skip_" "id:61, phase:1, pass, log, skip:1"
SecRule REQUEST_URI "/skip_" "id:62, phase:1, t:none, log, deny, status:500"
SecRule REQUEST_URI "/skip_" "id:63, phase:1, t:none, log, deny, status:403"
`,
})

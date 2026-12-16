// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

// A removal range that includes ID 0 must not drop the SecMarker a pending skipAfter waits for.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Removal by ID range keeps SecMarkers",
		Enabled:     true,
		Name:        "ctl_marker.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "ctl ruleRemoveById range with 0 keeps markers",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/static/x?q=attack",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{100, 200, 300},
							NonTriggeredRules: []int{50, 210},
							Interruption: &profile.ExpectedInterruption{
								Status: 403,
								RuleID: 300,
								Action: "deny",
							},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REQUEST_URI "@beginsWith /static/" "id:100,phase:1,pass,log,ctl:ruleRemoveById=0-99"
SecRule REQUEST_URI "@beginsWith /static/" "id:50,phase:1,deny,log,status:401"
SecRule REQUEST_METHOD "@streq GET" "id:200,phase:1,pass,log,skipAfter:END_CHECKS"
SecRule &REQUEST_HEADERS:Content-Type "@eq 0" "id:210,phase:1,deny,log,status:415"
SecMarker END_CHECKS
SecRule ARGS "@contains attack" "id:300,phase:1,deny,log,status:403"
`,
})

// Load-time SecRuleRemoveById over a range that includes 0 must keep SecMarkers.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Load-time removal by ID range keeps SecMarkers",
		Enabled:     true,
		Name:        "ctl_marker_load.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "SecRuleRemoveById range with 0 keeps markers",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/x?q=attack",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{500, 600},
							NonTriggeredRules: []int{50, 510},
							Interruption: &profile.ExpectedInterruption{
								Status: 403,
								RuleID: 600,
								Action: "deny",
							},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REQUEST_URI "@beginsWith /x" "id:50,phase:1,deny,log,status:401"
SecRule REQUEST_METHOD "@streq GET" "id:500,phase:1,pass,log,skipAfter:END_CHECKS_LOAD"
SecRule &REQUEST_HEADERS:Content-Type "@eq 0" "id:510,phase:1,deny,log,status:415"
SecMarker END_CHECKS_LOAD
SecRule ARGS "@contains attack" "id:600,phase:1,deny,log,status:403"
SecRuleRemoveById 0-99
`,
})

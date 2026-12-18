// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "M4tteoP",
		Description: "Test if flow actions are working with both the Engine On and DetectionOnly mode, only by parent rules",
		Enabled:     true,
		Name:        "flow_actions.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "flaw_actions",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{1, 4},
							NonTriggeredRules: []int{2, 3},
						},
					},
				},
			},
		},
	},
	Rules: `
	SecRuleEngine DetectionOnly
	SecRule REQUEST_URI "@unconditionalMatch" "id:1,phase:1,pass,log,skipAfter:END-REPORTING"
	SecAction "id:2,phase:1,deny,status:403,log,msg:'Should not be triggered, being skipped by skipAfter of rule 1'"
	SecMarker "END-REPORTING"

	SecRule REQUEST_URI "@unconditionalMatch" "id:3,phase:2,pass,log,skipAfter:END,chain"
	SecRule REQUEST_URI "@rx /UrlThatWillNotMatch" "log"
	SecAction "id:4,phase:2,deny,status:403,log,msg:'Should match because rule 3 should not be triggered, not being the whole chain matched'"
	SecMarker "END"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "M4tteoP",
		Description: "allow and skip act in the phase the rule is defined for",
		Enabled:     true,
		Name:        "flow_actions_own_phase.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "phase 3 allow does not pass a phase 2 deny",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method:  "POST",
							URI:     "/download",
							Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
							Data:    "q=<script",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{200},
							NonTriggeredRules: []int{300},
							Interruption: &profile.ExpectedInterruption{
								Status: 403,
								RuleID: 200,
								Action: "deny",
							},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRuleEngine On
SecRequestBodyAccess On
SecRule ARGS_POST "@contains <script" "id:200,phase:2,deny,log,status:403"
SecRule REQUEST_URI "@beginsWith /download" "id:300,phase:3,allow,log"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "M4tteoP",
		Description: "skip counts the rules of the phase the rule is defined for",
		Enabled:     true,
		Name:        "flow_actions_own_phase_skip.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "phase 2 skip",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "POST",
							URI:    "/app",
							Headers: map[string]string{
								"Content-Type":   "application/json",
								"X-Original-URL": "/admin",
							},
							Data: "{}",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{420},
							NonTriggeredRules: []int{410},
							Interruption: &profile.ExpectedInterruption{
								Status: 403,
								RuleID: 420,
								Action: "deny",
							},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "@beginsWith application/json" "id:400,phase:2,pass,log,skip:1"
SecRule REQUEST_BODY "@contains <script" "id:410,phase:2,deny,log,status:403"
SecRule REQUEST_HEADERS:X-Original-URL "@rx ." "id:420,phase:2,deny,log,status:403"
`,
})

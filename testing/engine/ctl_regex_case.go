// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "corazawaf",
		Description: "Regex exclusion keys match names case-insensitively",
		Enabled:     true,
		Name:        "ctl_regex_case.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "regex keys with capitals in ARGS_GET exclusions",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/api/case-test?SORT=attack",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{7380, 7381, 7383},
							NonTriggeredRules: []int{7382, 7384},
						},
					},
				},
			},
		},
		{
			Title: "regex key with a capital in a negated class keeps lower-case header names inspected",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method:  "GET",
							URI:     "/api/header-case",
							Headers: map[string]string{"X-Api-Version": "attack"},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{7390, 7391, 7392},
						},
					},
				},
			},
		},
		{
			Title: "a regex key used by ctl and by a rule still matches a line feed in the rule",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/api/selector-dotall?c1sel%0Ax=attack",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{7396},
						},
					},
				},
			},
		},
		{
			Title: "ctl ruleRemoveTargetById regex key matches vertical tab with \\s",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/api/ctl-vspace?a%0bb=attack",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{7397},
							NonTriggeredRules: []int{7398},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRuleEngine On
SecRequestBodyAccess On

SecRule REQUEST_URI "@beginsWith /api/case-test" "id:7380,phase:1,pass,log,\
	ctl:ruleRemoveTargetById=7381;ARGS_GET:/[^A-Z0-9_]/,\
	ctl:ruleRemoveTargetById=7382;ARGS_GET:/^SORT$/"
SecRule ARGS_GET "@rx attack" "id:7381,phase:1,log"
SecRule ARGS_GET "@rx attack" "id:7382,phase:1,log"
SecRule ARGS_GET|!ARGS_GET:/[^A-Z0-9_]/ "@rx attack" "id:7383,phase:1,log"
SecRule ARGS_GET|!ARGS_GET:/^SORT$/ "@rx attack" "id:7384,phase:1,log"

SecRule REQUEST_URI "@beginsWith /api/header-case" "id:7390,phase:1,pass,log,\
	ctl:ruleRemoveTargetById=7391;REQUEST_HEADERS:/^[^X]/,\
	ctl:ruleRemoveTargetById=7392;REQUEST_HEADERS:/^[^x]/"
SecRule REQUEST_HEADERS "@rx attack" "id:7391,phase:1,log"
SecRule REQUEST_HEADERS "@rx attack" "id:7392,phase:1,log"

# The ctl compiles the key first; the rule must still get its own dot-all compile.
SecAction "id:7395,phase:1,pass,nolog,ctl:ruleRemoveTargetById=999;ARGS:/^c1sel.x$/"
SecRule ARGS:/^c1sel.x$/ "@rx attack" "id:7396,phase:1,log,pass"

SecRule REQUEST_URI "@beginsWith /api/ctl-vspace" "id:7397,phase:1,pass,log,\
	ctl:ruleRemoveTargetById=7398;ARGS:/^a\sb$/"
SecRule ARGS "@rx attack" "id:7398,phase:1,log"
`,
})

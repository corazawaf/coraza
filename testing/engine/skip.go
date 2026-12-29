// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !coraza.rule.multiphase_evaluation

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "M4tteoP",
		Description: "Tests skip actions",
		Enabled:     true,
		Name:        "skip.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "skip actions",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/firstskip",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{1, 2},
							NonTriggeredRules: []int{3},
							Interruption: &profile.ExpectedInterruption{
								Status: 500,
								Data:   "",
								RuleID: 2,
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

# Skip action of rule 1 will skip the next rule (if any) of the same phase. Therefore rule 3 will be skipped and rule 2 will be triggered.
SecRule REQUEST_URI "/firstskip" "id:1, phase:1, skip:1,log"
SecRule REQUEST_URI "/firstskip" "id:2, phase:2, t:none, log, deny, status:500"
SecRule REQUEST_URI "/firstskip" "id:3, phase:1, t:none, log, deny, status:500"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "M4tteoP",
		Description: "Tests skip actions",
		Enabled:     true,
		Name:        "skip_2.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "skip actions",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/phase_skip",
							Method:  "POST",
							Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
							Data:    "phase_skip",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{20, 21},
							Interruption: &profile.ExpectedInterruption{
								Status: 500,
								Data:   "",
								RuleID: 21,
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
SecRequestBodyAccess On

# Skip action works only within the current phase, rule 20 should not skip rule 21 
SecRule REQUEST_URI "/phase_skip" "id:20, phase:1, skip:1,log"
SecRule REQUEST_BODY "phase_skip" "id:21, phase:2, t:none, log, deny, status:500"
`,
})
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "M4tteoP",
		Description: "Tests skip actions",
		Enabled:     true,
		Name:        "skip_3.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "skip actions",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/phase_multi_skip",
							Method:  "POST",
							Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
							Data:    "phase_multi_skip",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{30, 31},
							NonTriggeredRules: []int{32},
						},
					},
				},
			},
		},
	},
	Rules: `
SecDebugLogLevel 5
SecRequestBodyAccess On

# Skip action works only within the current phase, rule 30 should skip rule 32, not rule 31
SecRule REQUEST_URI "/phase_multi_skip" "id:30, phase:2, skip:1,log"
SecRule REQUEST_URI "/phase_multi_skip" "id:31, phase:1,pass, log"
SecRule REQUEST_BODY "phase_multi_skip" "id:32, phase:2, t:none, log, deny, status:500"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "M4tteoP",
		Description: "Tests skipafter action",
		Enabled:     true,
		Name:        "skipafter.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "skipafter action",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/single_skipafter_phase",
							Method:  "POST",
							Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
							Data:    "single_skipafter_phase",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{40, 41},
							Interruption: &profile.ExpectedInterruption{
								Status: 500,
								Data:   "",
								RuleID: 41,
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

# SkipAfter action works only within the current phase
SecRule REQUEST_URI "/single_skipafter_phase" "id:40, phase:1, skipAfter:LOCATION_ONE,log"
SecRule REQUEST_URI|REQUEST_BODY "single_skipafter_phase" "id:41, phase:2, t:none, log, deny, status:500"
SecMarker LOCATION_ONE
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "M4tteoP",
		Description: "Tests skipafter action",
		Enabled:     true,
		Name:        "skipafter_2.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "skipafter action",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/multi_skipafter_phase",
							Method:  "POST",
							Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
							Data:    "multi_skipafter_phase",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{50, 51},
							NonTriggeredRules: []int{52},
						},
					},
				},
			},
		},
	},
	Rules: `
SecDebugLogLevel 5

# skipAfter action works only within the current phase, rule 50 should skip rule 52, not rule 51
SecRule REQUEST_URI "/multi_skipafter_phase" "id:50, phase:2, skipAfter:LOCATION_TWO,log"
SecRule REQUEST_URI "/multi_skipafter_phase" "id:51, phase:1,pass, log"
SecRule REQUEST_BODY "multi_skipafter_phase" "id:52, phase:2, t:none, log, deny, status:500"
SecMarker LOCATION_TWO
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Description: "Tests skipafter action with a rule id target",
		Enabled:     true,
		Name:        "skipafter_3.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "skipafter rule id",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/rule_id",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{400, 403},
							NonTriggeredRules: []int{401, 402},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/removed",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{410, 413},
							NonTriggeredRules: []int{411, 412},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/other_phase",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{420, 422, 423},
							NonTriggeredRules: []int{421},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/removed_at_load",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{430, 433},
							NonTriggeredRules: []int{431, 432},
						},
					},
				},
			},
		},
	},
	Rules: `
SecDebugLogLevel 5

# skipAfter accepts the id of a rule; resumes with the rule that follows it
SecRule REQUEST_URI "@beginsWith /rule_id" "id:400,phase:1,pass,log,skipAfter:402"
SecRule REQUEST_URI "@beginsWith /rule_id" "id:401,phase:1,pass,log"
SecRule REQUEST_URI "@beginsWith /rule_id" "id:402,phase:1,pass,log"
SecRule REQUEST_URI "@beginsWith /rule_id" "id:403,phase:1,pass,log"
SecRule REQUEST_URI "@beginsWith /removed" "id:410,phase:1,pass,log,ctl:ruleRemoveById=412,skipAfter:412"
SecRule REQUEST_URI "@beginsWith /removed" "id:411,phase:1,pass,log"
SecRule REQUEST_URI "@beginsWith /removed" "id:412,phase:1,pass,log"
SecRule REQUEST_URI "@beginsWith /removed" "id:413,phase:1,pass,log"
SecRule REQUEST_URI "@beginsWith /other_phase" "id:420,phase:1,pass,log,skipAfter:422"
SecRule REQUEST_URI "@beginsWith /other_phase" "id:421,phase:1,pass,log"
SecRule REQUEST_URI "@beginsWith /other_phase" "id:422,phase:2,pass,log"
SecRule REQUEST_URI "@beginsWith /other_phase" "id:423,phase:1,pass,log"

# A rule removed when the configuration loads still ends the skip where it was
SecRule REQUEST_URI "@beginsWith /removed_at_load" "id:430,phase:1,pass,log,skipAfter:432"
SecRule REQUEST_URI "@beginsWith /removed_at_load" "id:431,phase:1,pass,log"
SecRule REQUEST_URI "@beginsWith /removed_at_load" "id:432,phase:1,pass,log"
SecRule REQUEST_URI "@beginsWith /removed_at_load" "id:433,phase:1,pass,log"
SecRuleRemoveById 432
# The place rule 432 leaves is not a rule: an update by id does not turn it into one that denies every request
SecRuleUpdateActionById 0-1 "phase:1,deny,status:500"
`,
})

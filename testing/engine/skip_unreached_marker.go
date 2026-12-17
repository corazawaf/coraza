// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Description: "skipAfter with a marker that is never reached must not skip later phases",
		Enabled:     true,
		Name:        "skipafter_unreached_marker.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "unreached skipAfter marker",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/unreached_marker",
							Method:  "POST",
							Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
							Data:    "unreached_marker",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{7101, 7103},
							NonTriggeredRules: []int{7102},
							Interruption: &profile.ExpectedInterruption{
								Status: 500,
								Data:   "",
								RuleID: 7103,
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

# The marker does not exist: the skip ends with phase 1, phase 2 still runs.
SecRule REQUEST_URI "/unreached_marker" "id:7101, phase:1, skipAfter:NO_SUCH_MARKER, log"
SecRule REQUEST_URI "/unreached_marker" "id:7102, phase:1, pass, log"
SecRule REQUEST_BODY "unreached_marker" "id:7103, phase:2, t:none, log, deny, status:500"
`,
})

// With multiphase evaluation a later phase rule also runs in phase 1 for its phase 1
// variables. A phase 1 skip, skipAfter, allow or deny passing over it there must not
// hide those variables from it: it then reads them in its own phase.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Description: "phase 1 flow control does not hide phase 1 variables from later phase rules",
		Enabled:     true,
		Name:        "skip_phase1_later_phase_rules.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "phase 1 flow control and later phase rules",
			Stages: []profile.Stage{
				{
					// A phase 1 skipAfter does not stop a phase 2 rule on phase 1 variables.
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?a1=evil"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{7111, 7112},
							Interruption:   &profile.ExpectedInterruption{Status: 403, RuleID: 7112, Action: "deny"},
						},
					},
				},
				{
					// A phase 1 skip counts only phase 1 rules.
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?a2=evil"},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{7121, 7122},
							NonTriggeredRules: []int{7123},
							Interruption:      &profile.ExpectedInterruption{Status: 403, RuleID: 7122, Action: "deny"},
						},
					},
				},
				{
					// A phase 1 allow:phase does not stop a phase 2 rule on phase 1 variables.
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?a3=evil"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{7131, 7132},
							Interruption:   &profile.ExpectedInterruption{Status: 403, RuleID: 7132, Action: "deny"},
						},
					},
				},
				{
					// A phase 1 allow:request does not stop a phase 3 rule on phase 1 variables.
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?a4=evil"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{7141, 7142},
							Interruption:   &profile.ExpectedInterruption{Status: 403, RuleID: 7142, Action: "deny"},
						},
					},
				},
				{
					// A phase 1 deny does not stop a logging phase rule on phase 1 variables.
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?a5=evil"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{7151, 7152},
							Interruption:   &profile.ExpectedInterruption{Status: 403, RuleID: 7151, Action: "deny"},
						},
					},
				},
				{
					// A phase 1 skipAfter whose target is a later phase rule does not stop that rule.
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?a6=evil"},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{7161, 7163},
							NonTriggeredRules: []int{7162},
							Interruption:      &profile.ExpectedInterruption{Status: 403, RuleID: 7163, Action: "deny"},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRuleEngine On

SecRule ARGS_GET_NAMES "@streq a1" "id:7111, phase:1, pass, skipAfter:END_7111"
SecRule ARGS:a1 "@streq evil" "id:7112, phase:2, deny, status:403"
SecMarker END_7111

SecRule ARGS_GET_NAMES "@streq a2" "id:7121, phase:1, pass, skip:1"
SecRule ARGS:a2 "@streq evil" "id:7122, phase:2, deny, status:403"
SecRule ARGS_GET_NAMES "@streq a2" "id:7123, phase:1, pass, log"

SecRule ARGS_GET_NAMES "@streq a3" "id:7131, phase:1, allow:phase"
SecRule REQUEST_URI "@contains a3=evil" "id:7132, phase:2, deny, status:403"

SecRule ARGS_GET_NAMES "@streq a4" "id:7141, phase:1, allow:request"
SecRule ARGS:a4 "@streq evil" "id:7142, phase:3, deny, status:403"

SecRule ARGS:a5 "@streq evil" "id:7151, phase:1, deny, status:403"
SecRule REQUEST_URI "@contains a5=evil" "id:7152, phase:5, pass, log"

SecRule ARGS_GET_NAMES "@streq a6" "id:7161, phase:1, pass, skipAfter:7163"
SecRule ARGS:a6 "@streq evil" "id:7162, phase:1, pass, log"
SecRule ARGS:a6 "@streq evil" "id:7163, phase:2, deny, status:403"
`,
})

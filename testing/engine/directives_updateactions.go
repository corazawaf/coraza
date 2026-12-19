// Copyright 2024 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "fzipi",
		Description: "Test SecRuleUpdateActionById directives",
		Enabled:     true,
		Name:        "SecRuleUpdateActionById.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "SecRuleUpdateActionById to pass",
			Stages: []profile.Stage{
				// Phase 1
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/phase1?param1=value1",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								1004,
							},
							// No interruption expected because pass action should replace deny
						},
					},
				},
				// Phase 2
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/phase2?param2=value2",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								1014,
							},
							Interruption: &profile.ExpectedInterruption{
								Status: 302,
								Data:   "https://www.example.com/",
								RuleID: 1014,
								Action: "redirect",
							},
						},
					},
				},
			},
		},
		{
			Title: "SecRuleUpdateActionById with non-disruptive actions preserves disruptive action",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test?param=trigger",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								2001,
							},
							Interruption: &profile.ExpectedInterruption{
								Status: 403,
								RuleID: 2001,
								Action: "deny",
							},
						},
					},
				},
			},
		},
		{
			Title: "SecRuleUpdateActionById issue #1414 - deny to pass should not block",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test?id=0",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								3001,
							},
							// No interruption expected - this is the bug from issue #1414
						},
					},
				},
			},
		},
		{
			Title: "SecRuleUpdateActionById range update - deny to pass should not block",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test?id=0",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								4001, 4002,
							},
							// No interruption expected - range update changed deny to pass
						},
					},
				},
			},
		},
		{
			Title: "SecRuleUpdateActionById block resolves to the default disruptive action",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test?single=attack1",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{5001},
							Interruption: &profile.ExpectedInterruption{
								Status: 403,
								RuleID: 5001,
								Action: "deny",
							},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test?range=attack1",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{5002},
							Interruption: &profile.ExpectedInterruption{
								Status: 403,
								RuleID: 5002,
								Action: "deny",
							},
						},
					},
				},
			},
		},
		{
			Title: "SecRuleUpdateActionById with several ids updates every listed rule",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test?multi=1",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								5101, 5102,
							},
							// No interruption expected - both listed rules were changed from deny to pass
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test?unlisted=1",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								5103,
							},
							// A rule that is not listed keeps its deny
							Interruption: &profile.ExpectedInterruption{
								Status: 403,
								RuleID: 5103,
								Action: "deny",
							},
						},
					},
				},
			},
		},
		{
			Title: "SecRuleUpdateActionById with a one-id range followed by another id updates both rules",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test?multirange=1",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								6001, 6002,
							},
							// No interruption expected - both rules were changed from deny to pass
						},
					},
				},
			},
		},
		{
			Title: "SecRuleUpdateActionById with a one-id range applies the update once",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test?once=1",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								7001, 7003,
							},
							NonTriggeredRules: []int{
								7002,
							},
						},
					},
				},
			},
		},
		{
			Title: "SecRuleUpdateActionById skips a missing id and updates the rest",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test?skip=1",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								8001, 8003,
							},
						},
					},
				},
			},
		},
		{
			Title: "SecRuleUpdateActionById applies the update once to a rule matched by an id and a range",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test?overlap=1",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								7011, 7022,
							},
							NonTriggeredRules: []int{
								7021,
							},
						},
					},
				},
			},
		},
	},
	Rules: `
	# Test 1: Updating deny to pass
	SecRule ARGS "@contains value1" "phase:1,id:1004,deny"
    SecRule ARGS "@contains value1" "phase:1,id:1005,log"
    SecRuleUpdateActionById 1004 "pass"

    SecRule ARGS "@contains value2" "phase:2,id:1014,block,deny"
	SecRuleUpdateActionById 1014 "redirect:'https://www.example.com/',status:302"

	# Test 2: Updating with non-disruptive actions should preserve disruptive action
	SecRule ARGS:param "@contains trigger" "phase:1,id:2001,deny,status:403"
	SecRuleUpdateActionById 2001 "log,auditlog"

	# Test 3: Issue #1414 - exact scenario from the GitHub issue
	SecRule ARGS:id "@eq 0" "id:3001, phase:1,deny,status:403,msg:'Invalid id',log,auditlog"
	SecRuleUpdateActionById 3001 "log,pass"

	# Test 4: Range update - same scenario as test 3 but with two rules updated via range
	SecRule ARGS:id "@eq 0" "id:4001, phase:1,deny,status:403,msg:'Invalid id',log,auditlog"
	SecRule ARGS:id "@eq 0" "id:4002, phase:1,deny,status:403,msg:'Invalid id',log,auditlog"
	SecRuleUpdateActionById 4001-4002 "log,pass"

	# Test 5: block in an update resolves to the SecDefaultAction disruptive action
	SecDefaultAction "phase:2,deny,status:403,log"
	SecRule ARGS:single "@contains attack1" "phase:2,id:5001,deny"
	SecRuleUpdateActionById 5001 "block"
	SecRule ARGS:range "@contains attack1" "phase:2,id:5002,pass"
	SecRule ARGS:range "@contains attack1" "phase:2,id:5003,pass"
	SecRuleUpdateActionById 5002-5003 "block"

	# Test 6: Several ids in one directive - every listed rule is updated, a rule left out keeps its deny
	SecRule ARGS:multi "@eq 1" "id:5101, phase:1,deny,status:403,log"
	SecRule ARGS:multi "@eq 1" "id:5102, phase:1,deny,status:403,log"
	SecRule ARGS:unlisted "@eq 1" "id:5103, phase:1,deny,status:403,log"
	SecRuleUpdateActionById 5101 5102 "log,pass"

	# Test 7: A one-id range followed by another id - both rules are updated
	SecRule ARGS:multirange "@eq 1" "id:6001, phase:1,deny,status:403,log"
	SecRule ARGS:multirange "@eq 1" "id:6002, phase:1,deny,status:403,log"
	SecRuleUpdateActionById 6001-6001 6002 "log,pass"

	# Test 8: A one-id range applies the update once - the added setvar runs once, so tx.once is 1, not 2
	SecRule ARGS:once "@eq 1" "id:7001, phase:1,pass,log"
	SecRuleUpdateActionById 7001-7001 "setvar:tx.once=+1"
	SecRule TX:once "@eq 2" "id:7002, phase:1,deny,status:403,log"
	SecRule TX:once "@eq 1" "id:7003, phase:1,pass,log"
	# Test 9: A missing id in the list (8002) is skipped, and the ids after it are still updated
	SecRule ARGS:skip "@eq 1" "id:8001, phase:1,deny,status:403,log"
	SecRule ARGS:skip "@eq 1" "id:8003, phase:1,deny,status:403,log"
	SecRuleUpdateActionById 8001 8002 8003 "log,pass"
	# Test 10: A rule matched by an id and by a range of the same list is updated once - tx.overlap is 1, not 2
	SecRule ARGS:overlap "@eq 1" "id:7011, phase:1,pass,log"
	SecRuleUpdateActionById 7011 7010-7019 "setvar:tx.overlap=+1"
	SecRule TX:overlap "@eq 2" "id:7021, phase:1,deny,status:403,log"
	SecRule TX:overlap "@eq 1" "id:7022, phase:1,pass,log"
	`,
})

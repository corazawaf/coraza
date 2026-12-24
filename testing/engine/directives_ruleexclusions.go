// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "M4tteoP",
		Description: "Test SecRuleUpdateTarget directives",
		Enabled:     true,
		Name:        "SecRuleUpdateTarget.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "SecRuleUpdateTarget",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/index.php?t1=aaa&t2=bbb",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/x-www-form-urlencoded",
								"Cookie":       "cookie=aaa",
							},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								20,
								30,
								50,
								62,
								51,
								70,
								90,
							},
							NonTriggeredRules: []int{
								10,
								12,
								16,
								18,
								40,
								60,
								61,
								170,
								171,
								181,
							},
						},
					},
				},
			},
		},
		{
			Title: "SecRuleUpdateTargetByMsg",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/index.php?t1=aaa",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/x-www-form-urlencoded",
							},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								70,
								81,
							},
							NonTriggeredRules: []int{
								80,
							},
						},
					},
				},
			},
		},
	},
	Rules: `
	# ARGS:t1 is removed by SecRuleUpdateTargetById, rule 10 should not be triggered
	SecRule ARGS:t1 "@rx aaa" "id:10,phase:1,log"
	SecRuleUpdateTargetById 10 "!ARGS:t1"

	# ARGS:t2 is removed by SecRuleUpdateTargetById, rule 12 (in range ids 11-13) should not be triggered
	SecRule ARGS:t2 "@rx bbb" "id:12,phase:1,log"
	SecRuleUpdateTargetById 11-13 "!ARGS:t2"

	# ARGS:t2 is removed by SecRuleUpdateTargetById, rules 16 and 18 (ids after a range) should not be triggered
	SecRule ARGS:t2 "@rx bbb" "id:16,phase:1,log"
	SecRule ARGS:t2 "@rx bbb" "id:18,phase:1,log"
	SecRuleUpdateTargetById 13-15 16 18 "!ARGS:t2"
	
	# ARGS:t1 is removed by SecRuleUpdateTargetById, but REQUEST_COOKIES should still trigger rule 20
	SecRule ARGS:t1|REQUEST_COOKIES "@rx aaa" "id:20,phase:1,log"
	SecRuleUpdateTargetById 20 "!ARGS:t1"

	# ARGS:t1 is added by SecRuleUpdateTargetById, it should trigger rule 30
	SecRule REQUEST_BODY "@rx aaa" "id:30,phase:1,log"
	SecRuleUpdateTargetById 30 "ARGS:t1"

	# ARGS:t19999 is added by SecRuleUpdateTargetById, it should not trigger rule 40
	SecRule REQUEST_BODY "@rx aaa" "id:40,phase:1,log"
	SecRuleUpdateTargetById 40 "ARGS:t19999"

	# ARGS:t1 is NOT removed by SecRuleUpdateTargetByTag, rule 50 should be triggered
	SecRule ARGS:t1 "@rx aaa" "id:50,phase:1,log,tag:tag-1"
	SecRuleUpdateTargetByTag tag-1111 "!ARGS:t1"

	# ARGS:t1 is NOT removed by SecRuleUpdateTargetByTag. Because case sensitive matching, rule 51 should be triggered
	SecRule ARGS:t1 "@rx aaa" "id:51,phase:1,log,tag:tag-1b"
	SecRuleUpdateTargetByTag tAg-1b "!ARGS:t1"

	# ARGS:t1 is removed by SecRuleUpdateTargetByTag, rule 60,61 should not be triggered.
	SecRule ARGS "@rx aaa" "id:60,phase:1,log,tag:tag-2"
	SecRule ARGS:t2 "@rx bbb" "id:61,phase:1,log,tag:tag-2"
	SecRule ARGS:t1|REQUEST_COOKIES "@rx aaa" "id:62,phase:1,log,tag:tag-2"
	# The tag might also be wrapped in double quotes
	SecRuleUpdateTargetByTag "tag-2" "!ARGS:t1|!ARGS:t2"

	# Target added by message (message holds spaces), rule 70 should be triggered
	SecRule REQUEST_BODY "@rx aaa" "id:70,phase:1,log,msg:'my msg 70'"
	SecRuleUpdateTargetByMsg "my msg 70" "ARGS:t1"

	# ARGS:t1 is removed by message, rule 80 should not be triggered
	SecRule ARGS:t1 "@rx aaa" "id:80,phase:1,log,msg:'excl msg'"
	SecRuleUpdateTargetByMsg "excl msg" "!ARGS:t1"

	# Message matching is case sensitive, rule 81 should be triggered
	SecRule ARGS:t1 "@rx aaa" "id:81,phase:1,log,msg:'excl case'"
	SecRuleUpdateTargetByMsg "EXCL CASE" "!ARGS:t1"

	# The tag may also be wrapped in single quotes: ARGS:t1 is added, rule 90 should be triggered
	SecRule REQUEST_BODY "@rx aaa" "id:90,phase:1,log,tag:tag-3"
	SecRuleUpdateTargetByTag 'tag-3' "ARGS:t1"

	# ARGS:t2 is removed from both rules: a one-id range followed by another id, rules 170 and 171 should not be triggered
	SecRule ARGS:t2 "@rx bbb" "id:170,phase:1,log"
	SecRule ARGS:t2 "@rx bbb" "id:171,phase:1,log"
	SecRuleUpdateTargetById 170-170 171 "!ARGS:t2"

	# ARGS:t2 is removed from rule 181: the missing first id (180) is skipped, rule 181 should not be triggered
	SecRule ARGS:t2 "@rx bbb" "id:181,phase:1,log"
	SecRuleUpdateTargetById 180 181 "!ARGS:t2"

	`,
})

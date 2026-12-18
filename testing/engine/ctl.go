// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "jptosso",
		Description: "Test if the ctl action works",
		Enabled:     true,
		Name:        "ctl.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "actions",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "POST",
							URI:    "/test.php?id=1234",
							Data:   "pineapple=pizza",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								1,
								4,
								100,
								103,
								105,
							},
							NonTriggeredRules: []int{
								2,
								3,
								5,
								6,
								7,
								444,
							},
						},
					},
				},
			},
		},
		{
			Title: "ruleRemoveTargetById whole collection",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/test.php?foo=bar&baz=qux",
						},
						Output: profile.ExpectedOutput{
							// Rule 200 removes all ARGS_GET from rule 201, so rule 201 should not match
							NonTriggeredRules: []int{201},
							TriggeredRules:    []int{200},
						},
					},
				},
			},
		},
		{
			Title: "ruleRemoveTargetById regex key",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							// json.0.desc and json.1.desc match the regex; they are the only args
							URI: "/api/jobs?json.0.desc=attack&json.1.desc=attack",
						},
						Output: profile.ExpectedOutput{
							// Rule 300 logs and removes ARGS_GET:/^json\.\d+\.desc$/ from rule 301.
							// Rule 301 would normally match the attack args but they are excluded by ctl.
							TriggeredRules:    []int{300},
							NonTriggeredRules: []int{301},
						},
					},
				},
			},
		},
		{
			// A regex removal carries an empty KeyStr, which must not match an
			// argument or cookie whose name is "" (GHSA-g4qm-m288-5cp9).
			Title: "ruleRemoveTargetById regex key keeps empty-named keys",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/api/jobs?json.0.desc=attack&=attack",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{300, 301},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/api/cookie-test",
							Headers: map[string]string{
								"Cookie": "__utma=attack; \x01=attack",
							},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{370, 371},
						},
					},
				},
			},
		},
		{
			Title: "ruleRemoveTargetById regex key dot matches a line feed",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/api/dotall?k%0Al=attack",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{380},
							NonTriggeredRules: []int{381},
						},
					},
				},
			},
		},
		{
			Title: "ruleRemoveTargetById regex key (POST JSON body)",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "POST",
							URI:    "/api/jsonjobs",
							Headers: map[string]string{
								"Content-Type": "application/json",
							},
							// JSON array → ARGS_POST: json.0.desc=attack, json.1.desc=attack
							Data: `[{"desc": "attack"}, {"desc": "attack"}]`,
						},
						Output: profile.ExpectedOutput{
							// Rule 310 sets the JSON body processor.
							// Rule 311 removes ARGS_POST matching /^json\.\d+\.desc$/ from rule 312.
							// Rule 312 would normally match "attack" but must be suppressed.
							TriggeredRules:    []int{310, 311},
							NonTriggeredRules: []int{312},
						},
					},
				},
			},
		},
		{
			Title: "ruleRemoveTargetByTag regex key",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							// json.0.desc and json.1.desc match the regex; rule 321 is tagged OWASP_CRS
							URI: "/api/tag-test?json.0.desc=attack&json.1.desc=attack",
						},
						Output: profile.ExpectedOutput{
							// Rule 320 removes ARGS_GET:/^json\.\d+\.desc$/ from all rules tagged OWASP_CRS.
							// Rule 321 (tagged OWASP_CRS) would normally match the attack args but must be suppressed.
							TriggeredRules:    []int{320},
							NonTriggeredRules: []int{321},
						},
					},
				},
			},
		},
		{
			Title: "ruleRemoveTargetByMsg regex key",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							// json.0.desc and json.1.desc match the regex; rule 331 has msg:'web shell detection'
							URI: "/api/msg-test?json.0.desc=attack&json.1.desc=attack",
						},
						Output: profile.ExpectedOutput{
							// Rule 330 removes ARGS_GET:/^json\.\d+\.desc$/ from all rules with msg:'web shell detection'.
							// Rule 331 would normally match the attack args but must be suppressed.
							TriggeredRules:    []int{330},
							NonTriggeredRules: []int{331},
						},
					},
				},
			},
		},
		{
			Title: "ruleRemoveTargetById chain child",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/api/chain-id?json.content=attack",
						},
						Output: profile.ExpectedOutput{
							// Rule 340 removes ARGS_GET:json.content from rule 341.
							// Rule 341 is a chain whose child inspects ARGS_GET; the exclusion must
							// propagate to the chain child.
							TriggeredRules:    []int{340},
							NonTriggeredRules: []int{341},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/api/chain-id?other=attack",
						},
						Output: profile.ExpectedOutput{
							// Negative: ctl removes ARGS_GET:json.content only. ARGS_GET:other is
							// not excluded, so the chain child must still match.
							TriggeredRules: []int{340, 341},
						},
					},
				},
			},
		},
		{
			Title: "ruleRemoveTargetByMsg chain child",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/api/chain-msg?json.content=attack",
						},
						Output: profile.ExpectedOutput{
							// Rule 360 removes ARGS_GET:json.content from all rules whose parent
							// has msg:'argument too long'. Rule 361 is a chain with that parent msg
							// whose child inspects ARGS_GET; the exclusion must propagate.
							TriggeredRules:    []int{360},
							NonTriggeredRules: []int{361},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/api/chain-msg?other=attack",
						},
						Output: profile.ExpectedOutput{
							// Negative: only ARGS_GET:json.content is removed; chain child still fires on `other`.
							TriggeredRules: []int{360, 361},
						},
					},
				},
			},
		},
		{
			Title: "ruleRemoveTargetByTag chain child",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/api/chain-tag?json.content=attack",
						},
						Output: profile.ExpectedOutput{
							// Rule 350 removes ARGS_GET:json.content from all rules tagged OWASP_CRS.
							// Rule 351 is a chain tagged OWASP_CRS whose child inspects ARGS_GET; the
							// exclusion must propagate to the chain child.
							TriggeredRules:    []int{350},
							NonTriggeredRules: []int{351},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/api/chain-tag?other=attack",
						},
						Output: profile.ExpectedOutput{
							// Negative: only ARGS_GET:json.content is removed; chain child still fires on `other`.
							TriggeredRules: []int{350, 351},
						},
					},
				},
			},
		},
		{
			// seclang-spec ADR-0034: once ctl:ruleEngine=Off has run, no later rule of the
			// transaction is evaluated, so a later ctl:ruleEngine cannot undo it.
			Title: "ruleEngine=Off is final for the transaction",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/engine-test?engine_off=1&mode=on",
						},
						Output: profile.ExpectedOutput{
							// Rule 402 would set the engine back On and let rule 404 deny.
							TriggeredRules:    []int{400},
							NonTriggeredRules: []int{401, 402, 404},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/engine-test?engine_off=1&mode=detect",
						},
						Output: profile.ExpectedOutput{
							// Rule 403 would set DetectionOnly, and rule 404 would inspect phase 2.
							TriggeredRules:    []int{400},
							NonTriggeredRules: []int{401, 403, 404},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/engine-test?mode=on",
						},
						Output: profile.ExpectedOutput{
							// Negative: without Off the later rules run and rule 404 denies.
							TriggeredRules:    []int{401, 402, 404},
							NonTriggeredRules: []int{400},
							Interruption: &profile.ExpectedInterruption{
								RuleID: 404,
								Action: "deny",
								Status: 403,
							},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/engine-test?chain_off=1&mode=on",
						},
						Output: profile.ExpectedOutput{
							// The chain link of rule 411 would set the engine back On and let rule 404 deny.
							TriggeredRules:    []int{401, 402},
							NonTriggeredRules: []int{411, 412, 404},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/engine-test?chain_last_off=1",
						},
						Output: profile.ExpectedOutput{
							// Off set by the last link: the chain matches, then nothing else runs.
							TriggeredRules:    []int{401, 410},
							NonTriggeredRules: []int{412, 404},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/engine-log?log_off=1",
						},
						Output: profile.ExpectedOutput{
							// Off set in the logging phase, where the interruption check does not
							// stop the loop: rule 421 comes later in phase 5 and must not run.
							TriggeredRules:    []int{420},
							NonTriggeredRules: []int{421},
						},
					},
				},
			},
		},
		{
			Title: "ruleRemoveTargetByTag shared by rules with removals of their own",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/api/bulk?a=attack&b=attack",
						},
						Output: profile.ExpectedOutput{
							// 391 removes ARGS:b itself, 392 does not.
							TriggeredRules:    []int{390, 392, 394},
							NonTriggeredRules: []int{391, 393},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/api/bulk?a=attack&c=attack",
						},
						Output: profile.ExpectedOutput{
							// 392 removes ARGS:c itself, 391 does not.
							TriggeredRules:    []int{390, 391, 394},
							NonTriggeredRules: []int{392, 393},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "POST",
							URI:    "/api/bulk",
							Data:   "a=attack&b=attack",
						},
						Output: profile.ExpectedOutput{
							// The removals reach ARGS_POST and ARGS_POST_NAMES under multiphase evaluation.
							TriggeredRules:    []int{390, 392, 394},
							NonTriggeredRules: []int{391, 393},
						},
					},
				},
			},
		},
	},
	Rules: `
SecDebugLogLevel 9
SecRequestBodyAccess On
SecAction "id:1, phase:1, ctl:ruleRemoveByTag=test, \
	ctl:ruleRemoveById=444, \
	ctl:ruleRemoveByMsg=test, \
	ctl:ruleRemoveTargetById=5;ARGS_GET:id, \
	ctl:ruleRemoveTargetByTag=test-tag;ARGS_GET:id, \
	ctl:ruleRemoveTargetByMsg=sometest;ARGS_GET:id, \
	ctl:forceRequestBodyVariable=On, \
	log"
SecAction "id: 2, phase: 1, log, tag:test"
SecAction "id: 3, phase: 1, log, msg:'test'"

# this rule should match
SecRule ARGS_GET "1234" "id: 4, phase: 1, log"
# this rule shouldn't match because of the CTL
SecRule ARGS_GET "1234" "id: 5, phase: 1, log"

#shouldnt match
SecRule ARGS_GET "1234" "id: 6, phase: 1, log, tag:test-tag"
SecRule ARGS_GET "1234" "id: 7, phase: 1, log, msg:'sometest'"

# should match
SecRule REQBODY_PROCESSOR "URLENCODED" "id:100,log,phase:2"
SecRule REQUEST_BODY "pizza" "id:103,log,phase:2"
SecRule ARGS_POST:pineapple "pizza" "id:105,log,phase:2"

SecAction "id:444,phase:2,log"

# ruleRemoveTargetById whole collection test: removes all ARGS_GET from rule 201
SecAction "id:200,phase:1,ctl:ruleRemoveTargetById=201;ARGS_GET,log"
SecRule ARGS_GET "@rx ." "id:201, phase:1, log"

# ruleRemoveTargetById regex key test (GET):
# Rule 300 removes ARGS_GET matching /^json\.\d+\.desc$/ from rule 301.
# Matching args (json.0.desc, json.1.desc) must NOT trigger rule 301.
SecRule REQUEST_URI "@beginsWith /api/jobs" "id:300,phase:1,pass,log,ctl:ruleRemoveTargetById=301;ARGS_GET:/^json\.\d+\.desc$/"
SecRule ARGS_GET "@rx attack" "id:301,phase:1,log"

# ruleRemoveTargetById regex key test (cookies):
# Rule 370 removes REQUEST_COOKIES matching /^__utm/ from rule 371. A cookie whose
# name trims to "" must still reach rule 371.
SecRule REQUEST_URI "@beginsWith /api/cookie-test" "id:370,phase:1,pass,log,ctl:ruleRemoveTargetById=371;REQUEST_COOKIES:/^__utm/"
SecRule REQUEST_COOKIES "@rx attack" "id:371,phase:1,log"

# ruleRemoveTargetById regex key test (line feed): the dot matches a line feed in
# the name, as in a rule's own regex selector.
SecRule REQUEST_URI "@beginsWith /api/dotall" "id:380,phase:1,pass,log,ctl:ruleRemoveTargetById=381;ARGS_GET:/^k.l$/"
SecRule ARGS_GET "@rx attack" "id:381,phase:1,log"

# ruleRemoveTargetById regex key test (POST JSON body):
# Rule 310 activates JSON body processor for application/json requests.
# Rule 311 removes ARGS_POST matching /^json\.\d+\.desc$/ from rule 312 when URI starts with /api/jsonjobs.
# JSON body [{"desc":"attack"},{"desc":"attack"}] → ARGS_POST: json.0.desc=attack, json.1.desc=attack.
# Rule 312 would normally match "attack" in ARGS_POST but must be suppressed by rule 311's CTL.
SecRule REQUEST_HEADERS:content-type "@beginsWith application/json" "id:310,phase:1,pass,log,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_URI "@beginsWith /api/jsonjobs" "id:311,phase:1,pass,log,ctl:ruleRemoveTargetById=312;ARGS_POST:/^json\.\d+\.desc$/"
SecRule ARGS_POST "@rx attack" "id:312,phase:2,log"

# ruleRemoveTargetByTag regex key test:
# Rule 320 removes ARGS_GET matching /^json\.\d+\.desc$/ from all rules tagged OWASP_CRS.
# Rule 321 is tagged OWASP_CRS and would normally match the attack args but must be suppressed.
SecRule REQUEST_URI "@beginsWith /api/tag-test" "id:320,phase:1,pass,log,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS_GET:/^json\.\d+\.desc$/"
SecRule ARGS_GET "@rx attack" "id:321,phase:1,log,tag:OWASP_CRS"

# ruleRemoveTargetByMsg regex key test:
# Rule 330 removes ARGS_GET matching /^json\.\d+\.desc$/ from all rules with msg:'web shell detection'.
# Rule 331 has msg:'web shell detection' and would normally match the attack args but must be suppressed.
SecRule REQUEST_URI "@beginsWith /api/msg-test" "id:330,phase:1,pass,log,ctl:ruleRemoveTargetByMsg=web shell detection;ARGS_GET:/^json\.\d+\.desc$/"
SecRule ARGS_GET "@rx attack" "id:331,phase:1,log,msg:'web shell detection'"

# ruleRemoveTargetById chain child test:
# Rule 340 removes ARGS_GET:json.content from rule 341. Rule 341 is a chain whose
# CHILD inspects ARGS_GET. The exclusion must propagate to the chain child or the
# request will be blocked by the child despite the ctl removal (issue #1610).
SecRule REQUEST_URI "@beginsWith /api/chain-id" "id:340,phase:1,pass,log,ctl:ruleRemoveTargetById=341;ARGS_GET:json.content"
SecRule REQUEST_METHOD "@rx ^GET$" "id:341,phase:1,log,chain"
    SecRule ARGS_GET "@rx attack" ""

# ruleRemoveTargetByTag chain child test (mirrors the CRS WordPress plugin case):
# Rule 350 removes ARGS_GET:json.content from all rules tagged OWASP_CRS. Rule 351
# is a chain tagged OWASP_CRS whose CHILD inspects ARGS_GET.
SecRule REQUEST_URI "@beginsWith /api/chain-tag" "id:350,phase:1,pass,log,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS_GET:json.content"
SecRule REQUEST_METHOD "@rx ^GET$" "id:351,phase:1,log,tag:OWASP_CRS,chain"
    SecRule ARGS_GET "@rx attack" ""

# ruleRemoveTargetByMsg chain child test:
# Rule 360 removes ARGS_GET:json.content from all rules with msg:'argument too long'.
# Rule 361 is a chain whose PARENT has that msg and whose CHILD inspects ARGS_GET.
SecRule REQUEST_URI "@beginsWith /api/chain-msg" "id:360,phase:1,pass,log,ctl:ruleRemoveTargetByMsg=argument too long;ARGS_GET:json.content"
SecRule REQUEST_METHOD "@rx ^GET$" "id:361,phase:1,log,msg:'argument too long',chain"
    SecRule ARGS_GET "@rx attack" ""

# Shared and per-rule target removals:
# Rule 390 removes ARGS:a and ARGS_NAMES:a from the rules tagged bulk-test (391, 392
# and 393), then ARGS:b from 391 only and ARGS:c from 392 only. Each rule must keep
# its own removals: 391 still inspects c and 392 still inspects b. Rule 394 is not
# tagged and still inspects a.
SecRule REQUEST_URI "@beginsWith /api/bulk" "id:390,phase:1,pass,log,\
	ctl:ruleRemoveTargetByTag=bulk-test;ARGS:a,\
	ctl:ruleRemoveTargetByTag=bulk-test;ARGS_NAMES:a,\
	ctl:ruleRemoveTargetById=391;ARGS:b,\
	ctl:ruleRemoveTargetById=392;ARGS:c"
SecRule ARGS "@rx attack" "id:391,phase:2,log,tag:bulk-test"
SecRule ARGS "@rx attack" "id:392,phase:2,log,tag:bulk-test"
SecRule ARGS_NAMES "@streq a" "id:393,phase:2,log,tag:bulk-test"
SecRule ARGS:a "@rx attack" "id:394,phase:2,log"

# ruleEngine=Off is final (seclang-spec ADR-0034):
# Rule 400 turns the engine off. Rules 402 and 403 come later in the same phase and
# would switch it back On or to DetectionOnly; once Off has run they must not run,
# and neither must rule 401 or the phase 2 rule 404.
SecRule ARGS_GET:engine_off "@streq 1" "id:400,phase:1,pass,log,ctl:ruleEngine=Off"
SecRule REQUEST_URI "@beginsWith /engine-test" "id:401,phase:1,pass,log"
SecRule ARGS_GET:mode "@streq on" "id:402,phase:1,pass,log,ctl:ruleEngine=On"
SecRule ARGS_GET:mode "@streq detect" "id:403,phase:1,pass,log,ctl:ruleEngine=DetectionOnly"
# Chains, as in ModSecurity v2: Off set by the last link still matches the chain (410).
# Off set by an earlier link stops the chain, which does not match, so the next link
# cannot set the engine back On (411). Either way rule 412 must not run.
SecRule ARGS_GET:chain_last_off "@streq 1" "id:410,phase:1,pass,log,chain"
    SecRule REQUEST_URI "@beginsWith /engine-test" "ctl:ruleEngine=Off"
SecRule ARGS_GET:chain_off "@streq 1" "id:411,phase:1,pass,log,ctl:ruleEngine=Off,chain"
    SecRule ARGS_GET:mode "@streq on" "ctl:ruleEngine=On"
SecRule REQUEST_URI "@beginsWith /engine-test" "id:412,phase:1,pass,log"
# Last, so that multiphase evaluation also runs it after the rules above.
SecRule REQUEST_URI "@beginsWith /engine-test" "id:404,phase:2,deny,status:403,log"
# Off set in the logging phase stops the rest of that phase too.
SecRule ARGS_GET:log_off "@streq 1" "id:420,phase:5,pass,log,ctl:ruleEngine=Off"
SecRule REQUEST_URI "@beginsWith /engine-log" "id:421,phase:5,pass,log"
`,
})

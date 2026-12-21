// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Description: "Regex keys read byte escapes as bytes",
		Enabled:     true,
		Name:        "variables_regex_key_byte_escapes.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "regex keys with byte escapes match non-Latin-1 names",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/?%d0%b8%d0%bc%d1%8f=attack"},
				Output: profile.ExpectedOutput{
					TriggeredRules:    []int{1, 2, 3, 4, 5, 6, 7, 10},
					NonTriggeredRules: []int{8, 9},
				},
			}}},
		},
		{
			Title: "regex keys with byte escapes and selectors naming code points above U+00FF keep their meaning",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/?%c5%82=attack"},
				Output: profile.ExpectedOutput{
					TriggeredRules:    []int{1, 2, 4, 5, 6, 7, 9},
					NonTriggeredRules: []int{3, 8, 10},
				},
			}}},
		},
		{
			Title: "regex variable keys and negations match vertical tab with \\s",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/?a%0bb=x"},
				Output: profile.ExpectedOutput{
					TriggeredRules:    []int{11},
					NonTriggeredRules: []int{12},
				},
			}}},
		},
	},
	Rules: `
SecRule ARGS_NAMES "@rx [\x80-\xff]" "id:1,phase:1,log"
SecRule ARGS:/[\x80-\xff]/ "@rx attack" "id:2,phase:1,log"
SecRule ARGS:/^\xd0\xb8\xd0\xbc\xd1\x8f$/ "@rx attack" "id:3,phase:1,log"
SecRule ARGS|!ARGS:/^[^\x80-\xff]+$/ "@rx attack" "id:4,phase:1,log"
SecAction "id:20,phase:1,nolog,pass,ctl:ruleRemoveTargetById=5;ARGS:/^[^\x80-\xff]+$/"
SecRule ARGS "@rx attack" "id:5,phase:1,log"
SecRule &ARGS:/[\x80-\xff]/ "@gt 0" "id:7,phase:1,log"
SecRule ARGS_NAMES "@rx ." "id:6,phase:1,log"
SecRule ARGS:/^a$/ "@rx attack" "id:8,phase:1,log"
SecRule ARGS|!ARGS:/[^a-z\x{c0}-\x{24f}]/ "@rx attack" "id:9,phase:1,log"
SecRule ARGS:/[^a-z\x{c0}-\x{24f}]/ "@rx attack" "id:10,phase:1,log"
SecRule ARGS:/^a\sb$/ "@rx x" "id:11,phase:1,log"
SecRule ARGS|!ARGS:/^a\sb$/ "@rx x" "id:12,phase:1,log"
`,
})

// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "jptosso",
		Description: "Test if the setvar action work",
		Enabled:     true,
		Name:        "setvar.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "setvar",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/fields?name=foo&var=foo&var=foo2",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{920271, 2, 4, 7},
							NonTriggeredRules: []int{5, 8, 10},
						},
					},
				},
			},
		},
		{
			Title: "setvar sign comes from the rule text",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/fields?signed=-tx.foo&number=%2b5",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{102, 104, 107},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule ARGS_NAMES "@rx ." \
	"id:921170,\
	nolog,\
	setvar:'TX.paramcounter_%{MATCHED_VAR_NAME}=+1'"

SecRule TX:/paramcounter_.*/ "@eq 2" "id:920271,log"

SecAction "id:1,nolog,setvar:TX.flag"
SecRule TX:flag "@streq 1" "id:2,log"
SecAction "id:3,nolog,setvar:!TX.flag"
SecRule &TX:flag "@eq 0" "id:4,log"
SecRule TX:flag "@unconditionalMatch" "id:5,log"
SecAction "id:6,nolog,setvar:'TX.empty='"
SecRule TX:empty "@rx ^$" "id:7,log"
SecRule TX:empty "@rx ." "id:8,log"
SecAction "id:9,nolog,setvar:'TX.%{tx.unset}=empty_key_marker'"
SecRule TX "@streq empty_key_marker" "id:10,log"

SecRule ARGS:signed "@rx ." "id:101,nolog,setvar:'TX.signed=%{MATCHED_VAR}'"
SecRule TX:signed "@streq -tx.foo" "id:102,log"
SecRule ARGS:number "@rx ." "id:103,nolog,setvar:'TX.number=%{MATCHED_VAR}'"
SecRule TX:number "@streq +5" "id:104,log"
SecAction "id:105,nolog,setvar:TX.score=5"
SecAction "id:106,nolog,setvar:TX.score=+%{TX.missing},setvar:TX.score=-%{Tx.missing},setvar:TX.score=+%{REQUEST_HEADERS.missing}"
SecRule TX:score "@streq 5" "id:107,log"
`,
})

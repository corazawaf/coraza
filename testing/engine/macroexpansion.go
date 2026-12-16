// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "jptosso",
		Description: "Test if the macro expansions work",
		Enabled:     true,
		Name:        "macroexpansion.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "macroexpansions",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{100, 150, 200, 301, 302},
							LogContains:       `[msg "json="]`,
							NonTriggeredRules: []int{901500},
						},
					},
				},
			},
		},
		{
			Title: "keyed names macros expand to the name",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/?action=view",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{303},
							NonTriggeredRules: []int{304},
						},
					},
				},
			},
		},
		{
			Title: "trailing opener stays text",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{306},
						},
					},
				},
			},
		},
		{
			Title: "keyless collection macro expands to a member",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/?only=value",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{401},
						},
					},
				},
			},
		},
		{
			Title: "rule msg and logdata reflect the current match in setvar",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{307, 308},
						},
					},
				},
			},
		},
	},
	Rules: `
SecAction "id:1,pass,setvar:'tx.inbound_anomaly_score_threshold=5',setvar:'tx.blocking_paranoia_level=1'"

SecRule TX:inbound_anomaly_score_threshold "@eq 5" "id:100,log,pass"

SecRule TX:inbound_anomaly_score_threshold "@eq %{tx.inbound_anomaly_ScorE_threshold}" "id:150,log,pass"

SecRule TX:blocking_paranoia_level "@eq 1" "id:200,log,pass"

SecRule TX:executing_paranoia_level "@lt %{tx.blocking_paranoia_level}" "id:901500,phase:1,log"

SecAction "id:300,pass,setvar:'tx.joined=a%{tx.unset}b'"
SecRule TX:joined "@streq ab" "id:301,log,pass"
SecAction "id:302,phase:1,pass,log,msg:'json=%{JSON.a}'"

SecRule ARGS_GET_NAMES "@streq %{ARGS_GET_NAMES.action}" "id:303,phase:1,log,pass"

SecRule ARGS_GET "@streq %{ARGS_NAMES.action}" "id:304,phase:1,log,pass"

SecAction "id:305,pass,nolog,setvar:'tx.openers=${ %{'"

SecRule TX:openers "@rx ^\$\{ %\{$" "id:306,log,pass"

SecRule ARGS:only "@streq %{ARGS}" "id:401,phase:1,log,pass"

SecRule TX:inbound_anomaly_score_threshold "@eq 5" "id:307,pass,msg:'%{MATCHED_VAR_NAME}',logdata:'%{MATCHED_VAR}',setvar:'tx.note=%{RULE.msg}=%{RULE.logdata}'"

SecRule TX:note "@streq TX:inbound_anomaly_score_threshold=5" "id:308,log,pass"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "jptosso",
		Description: "Test if rule logdata survives a SecAction in setvar",
		Enabled:     true,
		Name:        "macroexpansion_secaction.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "secaction keeps the previous match for rule logdata",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/?file=../../etc/passwd",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{312},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule ARGS "@contains ../" "id:310,phase:2,pass,nolog"

SecAction "id:311,phase:2,pass,nolog,msg:'m',logdata:'%{MATCHED_VAR}',setvar:'tx.v=%{RULE.logdata}'"

SecRule TX:v "@contains etc/passwd" "id:312,phase:2,log,pass"
`,
})

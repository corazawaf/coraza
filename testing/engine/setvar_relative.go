// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "setvar relative change is decided by the rule text",
		Enabled:     true,
		Name:        "setvar_relative.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "non-integer operand adds zero",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/login?bot_score=x",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{9103},
						},
					},
				},
			},
		},
		{
			Title: "plain assignment of a signed value is stored",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/login?val=-3",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{9106},
						},
					},
				},
			},
		},
		{
			Title: "sum beyond the int range saturates",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/login?big=9223372036854775807&huge=99999999999999999999&neg=-99999999999999999999",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{9109, 9111, 9113},
						},
					},
				},
			},
		},
	},
	Rules: `
SecAction "id:9100,phase:1,nolog,setvar:tx.risk=5"
SecRule ARGS:bot_score "@ge 0" "id:9101,phase:1,nolog,setvar:tx.risk=+%{ARGS.bot_score}"
SecRule TX:risk "@streq 5" "id:9103,phase:1,log"

SecAction "id:9104,phase:1,nolog,setvar:tx.a=10"
SecRule ARGS:val "@rx ." "id:9105,phase:1,nolog,setvar:tx.a=%{ARGS.val}"
SecRule TX:a "@streq -3" "id:9106,phase:1,log"

SecAction "id:9107,phase:1,nolog,setvar:tx.s=5"
SecRule ARGS:big "@rx ." "id:9108,phase:1,nolog,setvar:tx.s=+%{ARGS.big}"
SecRule TX:s "@streq 9223372036854775807" "id:9109,phase:1,log"
SecRule ARGS:huge "@rx ." "id:9110,phase:1,nolog,setvar:tx.h=5,setvar:tx.h=+%{ARGS.huge}"
SecRule TX:h "@streq 9223372036854775807" "id:9111,phase:1,log"
SecRule ARGS:neg "@rx ." "id:9112,phase:1,nolog,setvar:tx.g=5,setvar:tx.g=-%{ARGS.neg}"
SecRule TX:g "@streq 9223372036854775807" "id:9113,phase:1,log"
`,
})

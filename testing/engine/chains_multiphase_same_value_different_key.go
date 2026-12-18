// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build coraza.rule.multiphase_evaluation

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza contributors",
		Description: "Chain matches with the same variable and value under different keys are all counted in multiphase evaluation",
		Enabled:     true,
		Name:        "chains_multiphase_same_value_different_key.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "tx keys set in different phases",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/login",
							Method:  "POST",
							Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded", "User-Agent": "sqlmap"},
							Data:    "username=admin'--",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{140},
							Interruption: &profile.ExpectedInterruption{
								Status: 403,
								Data:   "",
								RuleID: 140,
								Action: "deny",
							},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On

SecRule REQUEST_HEADERS:User-Agent "@pm sqlmap" "id:110, phase:1, pass, nolog, setvar:'tx.signal_tool=1'"
SecRule ARGS_POST:username "@rx [^\w.@-]" "id:120, phase:2, pass, nolog, setvar:'tx.signal_username=1'"

SecRule REQUEST_FILENAME "@streq /login" "id:130, phase:2, pass, nolog, chain"
	SecRule TX:/^signal_/ "@eq 1" "setvar:'tx.login_score=+5'"
SecRule TX:login_score "@ge 10" "id:140, phase:2, deny, status:403, log"
`,
})

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build coraza.rule.multiphase_evaluation

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "a chain does not read a variable before it is populated",
		Enabled:     true,
		Name:        "chains_multiphase_variable_not_populated.yaml",
	},
	Tests: []profile.Test{{
		Title: "an exemption for empty bodies is not granted to a request with a body",
		Stages: []profile.Stage{{Stage: profile.SubStage{
			Input: profile.StageInput{
				URI:     "/",
				Method:  "POST",
				Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
				Data:    "id=attack",
			},
			Output: profile.ExpectedOutput{
				TriggeredRules:    []int{30},
				NonTriggeredRules: []int{10, 20},
				Interruption: &profile.ExpectedInterruption{
					Status: 403,
					RuleID: 30,
					Action: "deny",
				},
			},
		}}},
	}},
	Rules: `
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_METHOD "@streq POST" "id:10,phase:2,pass,log,chain"
	SecRule REQUEST_HEADERS:Content-Length|&ARGS_POST "@eq 0" "ctl:ruleRemoveById=30"
SecRule REQUEST_HEADERS:Content-Length|&ARGS_POST "@eq 0" "id:20,phase:2,pass,log,chain"
	SecRule REQUEST_METHOD "@streq POST" "ctl:ruleRemoveById=30"
SecRule ARGS_POST "@contains attack" "id:30,phase:2,deny,status:403,log"
`,
})

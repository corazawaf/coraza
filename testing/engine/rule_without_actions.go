// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// A rule without actions has no id, so coraza.rule.mandatory_rule_id_check refuses it.
//go:build !coraza.rule.mandatory_rule_id_check

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

// A rule with no action list still takes the SecDefaultAction list, so a blocking default blocks.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "A rule without actions inherits the disruptive SecDefaultAction",
		Enabled:     true,
		Name:        "rule_without_actions_deny.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "rule_without_actions_deny",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?q=attack1"},
						Output: profile.ExpectedOutput{
							Interruption: &profile.ExpectedInterruption{
								Status: 403,
								Action: "deny",
							},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?q=attack2"},
						Output: profile.ExpectedOutput{
							Interruption: &profile.ExpectedInterruption{
								Status: 403,
								Action: "deny",
							},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?q=fine"},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{930},
						},
					},
				},
			},
		},
	},
	Rules: `
SecDefaultAction "phase:2,deny,status:403,log,auditlog"

SecRule ARGS:q "@rx attack1"
SecRule ARGS:q "@rx attack2" ""
SecRule ARGS:q "@rx attack3" "id:930,phase:2,pass"
`,
})

// The non-disruptive defaults reach a rule with no action list too.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "A rule without actions inherits the non-disruptive SecDefaultAction",
		Enabled:     true,
		Name:        "rule_without_actions_setvar.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "rule_without_actions_setvar",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?q=attack1"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{931},
						},
					},
				},
				{
					// a chain member without actions still works and the chain runs
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?q=a&r=b"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{932},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?q=fine"},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{931, 932},
						},
					},
				},
			},
		},
	},
	Rules: `
SecDefaultAction "phase:2,pass,log,setvar:tx.hit=1"

SecRule ARGS:q "@rx attack1"
SecRule TX:hit "@eq 1" "id:931,phase:2,pass"

SecRule ARGS:q "@rx ^a$" "id:932,phase:2,chain"
    SecRule ARGS:r "@rx ^b$"
`,
})

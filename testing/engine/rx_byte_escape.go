// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "@rx escapes naming bytes of valid UTF-8 match those bytes",
		Enabled:     true,
		Name:        "rx_byte_escape.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "hex escapes match the bytes of U+2028",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?q=%E2%80%A8", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{816},
						Interruption:   &profile.ExpectedInterruption{RuleID: 816, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "octal escapes match the bytes of U+2028",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?r=%E2%80%A8", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{817},
						Interruption:   &profile.ExpectedInterruption{RuleID: 817, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "other input is not matched",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?q=abc&r=abc", Method: "GET"},
					Output: profile.ExpectedOutput{
						NonTriggeredRules: []int{816, 817},
					},
				},
			}},
		},
		{
			Title: "a negated @rx sees the character match, not the bytewise retry",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					// Two characters, six bytes: shorter than six characters, so the rule fires.
					Input: profile.StageInput{URI: "/?code=%E4%B8%AD%E6%96%87", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{818},
						Interruption:   &profile.ExpectedInterruption{RuleID: 818, Action: "deny", Status: 403},
					},
				},
			}},
		},
	},
	Rules: `
SecRule ARGS:q "@rx \xe2\x80\xa8" "id:816,phase:1,log,deny,status:403"
SecRule ARGS:r "@rx \342\200\250" "id:817,phase:1,log,deny,status:403"
SecRule ARGS:code "!@rx ^.{6,}$" "id:818,phase:1,log,deny,status:403"
`,
})

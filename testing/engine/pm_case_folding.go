// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "@pm matches a phrase with a non-ASCII capital as written",
		Enabled:     true,
		Name:        "pm_case_folding.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "phrase as written matches",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?q=%D0%90%D0%B4%D0%BC%D0%B8%D0%BD", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{843, 844},
					},
				},
			}},
		},
		{
			Title: "lower-cased spelling matches",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?q=%D0%B0%D0%B4%D0%BC%D0%B8%D0%BD", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{843, 844},
					},
				},
			}},
		},
		{
			Title: "unrelated value does not match",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?q=other", Method: "GET"},
					Output: profile.ExpectedOutput{
						NonTriggeredRules: []int{843, 844},
					},
				},
			}},
		},
	},
	Rules: "SecRuleEngine On\n" +
		"SecRule ARGS \"@pm Админ\" \"id:843,phase:2,pass,log\"\n" +
		"SecRule ARGS \"@pm Админ\" \"id:844,phase:2,pass,log,t:lowercase\"\n",
})

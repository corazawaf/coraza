// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "@pm splits its phrases on runs of white space",
		Enabled:     true,
		Name:        "pm_whitespace.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "double space does not make a phrase that matches everything",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/", Method: "DELETE"},
					Output: profile.ExpectedOutput{
						TriggeredRules:    []int{839},
						NonTriggeredRules: []int{840},
					},
				},
			}},
		},
		{
			Title: "listed method is not matched by the negated rule",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/", Method: "HEAD"},
					Output: profile.ExpectedOutput{
						NonTriggeredRules: []int{839, 840},
					},
				},
			}},
		},
		{
			Title: "tab separates two phrases",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?q=sp_oacreate", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{840},
					},
				},
			}},
		},
	},
	Rules: "SecRuleEngine On\n" +
		"SecRule REQUEST_METHOD \"!@pm GET  HEAD POST\" \"id:839,phase:1,pass,log\"\n" +
		"SecRule ARGS \"@pm xp_cmdshell\tsp_oacreate\" \"id:840,phase:2,pass,log\"\n",
})

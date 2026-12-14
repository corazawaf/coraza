// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "@restpath matches its template from the start of the URI",
		Enabled:     true,
		Name:        "restpath_anchor.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "template at the start of the path matches",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/cms/pages/1/edit?body=x", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{845},
					},
				},
			}},
		},
		{
			Title: "template inside the query string does not match",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/search?x=/cms/pages/1/edit", Method: "GET"},
					Output: profile.ExpectedOutput{
						NonTriggeredRules: []int{845},
					},
				},
			}},
		},
		{
			Title: "template further down the path does not match",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/index.php/cms/pages/1/edit", Method: "GET"},
					Output: profile.ExpectedOutput{
						NonTriggeredRules: []int{845},
					},
				},
			}},
		},
	},
	Rules: "SecRuleEngine On\n" +
		"SecRule REQUEST_URI \"@restpath /cms/pages/{page}/edit\" \"id:845,phase:1,pass,log\"\n",
})

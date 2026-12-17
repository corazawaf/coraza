// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

func trailingBlankTest(title, uri string, triggered, not []int) profile.Test {
	return profile.Test{
		Title: title,
		Stages: []profile.Stage{{
			Stage: profile.SubStage{
				Input: profile.StageInput{URI: uri, Method: "GET"},
				Output: profile.ExpectedOutput{
					TriggeredRules:    triggered,
					NonTriggeredRules: not,
				},
			},
		}},
	}
}

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "a text operator keeps the trailing blank of its argument",
		Enabled:     true,
		Name:        "operator_trailing_blank.yaml",
	},
	Tests: []profile.Test{
		trailingBlankTest("streq with a trailing blank matches the blank value", "/?v=foo%20", []int{846}, nil),
		trailingBlankTest("streq with a trailing blank does not match the bare value", "/?v=foo", nil, []int{846}),
		trailingBlankTest("within list ending in a blank finds its last entry", "/?w=.sql%20", []int{847}, nil),
		trailingBlankTest("negated beginsWith with a trailing blank fires without the blank", "/?h=Bearerx", []int{848}, nil),
		trailingBlankTest("negated beginsWith with a trailing blank does not fire with it", "/?h=Bearer%20x", nil, []int{848}),
	},
	Rules: "SecRuleEngine On\n" +
		"SecRule ARGS:v \"@streq foo \" \"id:846,phase:2,pass,log\"\n" +
		"SecRule ARGS:w \"@within .asa .bak .sql \" \"id:847,phase:2,pass,log\"\n" +
		"SecRule ARGS:h \"!@beginsWith Bearer \" \"id:848,phase:2,pass,log\"\n",
})

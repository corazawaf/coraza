// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

func leadingBlankTest(title, uri string, triggered, not []int) profile.Test {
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
		Description: "blanks before the operator name do not turn it into a regex",
		Enabled:     true,
		Name:        "operator_leading_blank.yaml",
	},
	Tests: []profile.Test{
		leadingBlankTest("blank before @streq uses the operator", "/?a=foo", []int{849}, nil),
		leadingBlankTest("blank before @streq does not match its own text", "/?a=%40streq%20foo", nil, []int{849}),
		leadingBlankTest("blank after ! uses the named operator", "/?b=/other", []int{850}, nil),
		leadingBlankTest("blank after ! does not fire when the operator matches", "/?b=/admin", nil, []int{850}),
		leadingBlankTest("tab before @beginsWith uses the operator", "/?c=/admin/x", []int{851}, nil),
		leadingBlankTest("a blank in front of ! stays a literal regex", "/?d=PUT", nil, []int{852}),
	},
	Rules: "SecRuleEngine On\n" +
		"SecRule ARGS:a \" @streq foo\" \"id:849,phase:2,pass,log\"\n" +
		"SecRule ARGS:b \"! @beginsWith /admin\" \"id:850,phase:2,pass,log\"\n" +
		"SecRule ARGS:c \"\t@beginsWith /admin\" \"id:851,phase:2,pass,log\"\n" +
		"SecRule ARGS:d \" !@within GET POST\" \"id:852,phase:2,pass,log\"\n",
})

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

func negatedRxTest(title, uri string, triggered, not []int) profile.Test {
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
		Description: "a negated @rx anchors to the whole value, not to each line",
		Enabled:     true,
		Name:        "negated_rx_multiline.yaml",
	},
	Tests: []profile.Test{
		negatedRxTest("clean value does not fire the negated rule", "/?id=123", nil, []int{853, 854, 855}),
		negatedRxTest("extra line after a clean line fires the negated rule", "/?id=12%0aabc", []int{853, 854}, nil),
		negatedRxTest("clean line after an extra line fires the negated rule", "/?id=abc%0a12", []int{853, 854}, nil),
		negatedRxTest("trailing line feed fires the negated rule", "/?id=12%0a", []int{853, 854}, nil),
		negatedRxTest("a (?m) written in the rule still applies", "/?id=abc%0a12", nil, []int{857}),
	},
	Rules: "SecRuleEngine On\n" +
		"SecRule ARGS:id \"!@rx ^[0-9]+$\" \"id:853,phase:2,pass,log\"\n" +
		"SecRule ARGS:id \"!^[0-9]+$\" \"id:854,phase:2,pass,log\"\n" +
		"SecRule ARGS:id \"!@rx ^[a-z0-9]+$\" \"id:855,phase:2,pass,log\"\n" +
		"SecRule ARGS:id \"!@rx (?m)^[0-9]+$\" \"id:857,phase:2,pass,log\"\n",
})

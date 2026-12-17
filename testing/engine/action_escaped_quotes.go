// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

func escapedQuotesTest(title, uri string, triggered, not []int) profile.Test {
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
		Description: "escaped quotes in action values are resolved",
		Enabled:     true,
		Name:        "action_escaped_quotes.yaml",
	},
	Tests: []profile.Test{
		escapedQuotesTest("setvar stores the apostrophe, not the backslash", "/?s1=0&s2=0", []int{854}, nil),
		escapedQuotesTest("setvar stores the double quotes, not the backslashes", "/?s1=0&s2=0", []int{856}, nil),
		escapedQuotesTest("skipAfter finds a marker with an apostrophe", "/?s1=1&s2=0", []int{859}, []int{858}),
		escapedQuotesTest("skipAfter finds a marker with double quotes", "/?s1=0&s2=1", []int{862}, []int{861}),
		escapedQuotesTest("rules between the skip and the marker run when no skip", "/?s1=0&s2=0", []int{858, 861}, nil),
	},
	Rules: "SecRuleEngine On\n" +
		"SecAction \"id:853,phase:1,pass,nolog,setvar:'TX.sq=o\\'brien'\"\n" +
		"SecRule TX:sq \"@streq o'brien\" \"id:854,phase:2,pass,log\"\n" +
		"SecAction \"id:855,phase:1,pass,nolog,setvar:'TX.dq=\\\"a\\\":\\\"b\\\"'\"\n" +
		"SecRule TX:dq \"@streq \\\"a\\\":\\\"b\\\"\" \"id:856,phase:2,pass,log\"\n" +
		"SecRule ARGS:s1 \"@streq 1\" \"id:857,phase:2,pass,nolog,skipAfter:'END_O\\'BRIEN'\"\n" +
		"SecRule ARGS:s1 \"@streq 0\" \"id:858,phase:2,pass,log\"\n" +
		"SecMarker \"END_O'BRIEN\"\n" +
		"SecRule ARGS:s1 \"@rx .\" \"id:859,phase:2,pass,log\"\n" +
		"SecRule ARGS:s2 \"@streq 1\" \"id:860,phase:2,pass,nolog,skipAfter:'END_\\\"X\\\"_FEED'\"\n" +
		"SecRule ARGS:s2 \"@streq 0\" \"id:861,phase:2,pass,log\"\n" +
		"SecMarker \"END_\\\"X\\\"_FEED\"\n" +
		"SecRule ARGS:s2 \"@rx .\" \"id:862,phase:2,pass,log\"\n",
})

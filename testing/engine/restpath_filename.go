// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

func restpathFilenameTest(title, uri string, triggered, not []int) profile.Test {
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
		Description: "@restpath on REQUEST_FILENAME keeps an encoded ? in the placeholder",
		Enabled:     true,
		Name:        "restpath_filename.yaml",
	},
	Tests: []profile.Test{
		restpathFilenameTest("REQUEST_FILENAME keeps the whole segment", "/users/1%3Fx?page=2", []int{854}, nil),
		restpathFilenameTest("REQUEST_FILENAME keeps the whole segment with a transformation", "/users/1%3Fx?page=2", []int{856}, nil),
		restpathFilenameTest("REQUEST_URI keeps the whole segment with t:lowercase", "/Users/X%3Fsuffix", []int{867}, nil),
		restpathFilenameTest("REQUEST_FILENAME keeps the segment before a literal", "/users/1%3Fx/posts/2", []int{858}, nil),
		restpathFilenameTest("REQUEST_URI still ends at the query string", "/users/1%3Fx?page=2", []int{860}, nil),
		restpathFilenameTest("REQUEST_URI ends at the first raw question mark", "/users/1?x=2", []int{860}, []int{861}),
		restpathFilenameTest("REQUEST_FILENAME is decoded once without placeholders", "/adm%2569n", []int{863}, []int{862}),
		restpathFilenameTest("REQUEST_FILENAME keeps an encoded slash in the placeholder", "/users/a%2Fb", []int{864}, nil),
		restpathFilenameTest("REQUEST_URI keeps an encoded slash in an absolute-form target with a raw #", "http://example.com/users/a%2Fb#x", []int{864, 865}, nil),
		func() profile.Test {
			t := restpathFilenameTest("REQUEST_URI keeps an encoded slash in a CONNECT target with a path", "shop.example:443/users/a%2Fb", []int{864, 865}, nil)
			t.Stages[0].Stage.Input.Method = "CONNECT"
			return t
		}(),
		restpathFilenameTest("REQUEST_FILENAME does not skip a second scheme", "x:evil:/admin", nil, []int{862}),
		restpathFilenameTest("REQUEST_URI does not skip a second scheme", "x:evil:/users/1", nil, []int{860}),
	},
	Rules: "SecRuleEngine On\n" +
		"SecRule REQUEST_FILENAME \"@restpath /users/{id}\" \"id:853,phase:1,pass,nolog\"\n" +
		"SecRule ARGS_PATH:id \"@streq 1?x\" \"id:854,phase:2,pass,log\"\n" +
		"SecRule REQUEST_FILENAME \"@restpath /users/{name}\" \"id:855,phase:1,pass,nolog,t:lowercase\"\n" +
		"SecRule ARGS_PATH:name \"@streq 1?x\" \"id:856,phase:2,pass,log\"\n" +
		"SecRule REQUEST_FILENAME \"@restpath /users/{uid}/posts/{pid}\" \"id:857,phase:1,pass,nolog\"\n" +
		"SecRule ARGS_PATH:uid \"@streq 1?x\" \"id:858,phase:2,pass,log\"\n" +
		"SecRule REQUEST_URI \"@restpath /users/{raw}\" \"id:859,phase:1,pass,nolog\"\n" +
		"SecRule ARGS_PATH:raw \"@rx ^1[?]?x?$|^1$\" \"id:860,phase:2,pass,log\"\n" +
		"SecRule ARGS_PATH:raw \"@contains ?\" \"id:861,phase:2,pass,log\"\n" +
		"SecRule REQUEST_FILENAME \"@restpath /admin\" \"id:862,phase:1,pass,log\"\n" +
		"SecRule REQUEST_FILENAME \"@streq /adm%69n\" \"id:863,phase:1,pass,log\"\n" +
		"SecRule ARGS_PATH:id \"@streq a/b\" \"id:864,phase:2,pass,log\"\n" +
		"SecRule ARGS_PATH:raw \"@streq a/b\" \"id:865,phase:2,pass,log\"\n" +
		"SecRule REQUEST_URI \"@restpath /users/{low}\" \"id:866,phase:1,pass,nolog,t:lowercase\"\n" +
		"SecRule ARGS_PATH:low \"@streq x?suffix\" \"id:867,phase:2,pass,log\"\n",
})

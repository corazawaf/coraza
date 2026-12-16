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
		restpathFilenameTest("REQUEST_FILENAME keeps the segment before a literal", "/users/1%3Fx/posts/2", []int{858}, nil),
		restpathFilenameTest("REQUEST_URI still ends at the query string", "/users/1%3Fx?page=2", []int{860}, nil),
		restpathFilenameTest("REQUEST_URI ends at the first raw question mark", "/users/1?x=2", []int{860}, []int{861}),
	},
	Rules: "SecRuleEngine On\n" +
		"SecRule REQUEST_FILENAME \"@restpath /users/{id}\" \"id:853,phase:1,pass,nolog\"\n" +
		"SecRule ARGS_PATH:id \"@streq 1?x\" \"id:854,phase:2,pass,log\"\n" +
		"SecRule REQUEST_FILENAME \"@restpath /users/{name}\" \"id:855,phase:1,pass,nolog,t:lowercase\"\n" +
		"SecRule ARGS_PATH:name \"@streq 1?x\" \"id:856,phase:2,pass,log\"\n" +
		"SecRule REQUEST_FILENAME \"@restpath /users/{uid}/posts/{pid}\" \"id:857,phase:1,pass,nolog\"\n" +
		"SecRule ARGS_PATH:uid \"@streq 1?x\" \"id:858,phase:2,pass,log\"\n" +
		"SecRule REQUEST_URI \"@restpath /users/{raw}\" \"id:859,phase:1,pass,nolog\"\n" +
		"SecRule ARGS_PATH:raw \"@rx ^1(?:%3F)?x?$|^1$\" \"id:860,phase:2,pass,log\"\n" +
		"SecRule ARGS_PATH:raw \"@contains ?\" \"id:861,phase:2,pass,log\"\n",
})

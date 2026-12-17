// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

// A second @restpath match must not replace the value an earlier match stored in
// ARGS_PATH; both stay visible to the rules that read it.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "@restpath keeps every distinct value of a path parameter",
		Enabled:     true,
		Name:        "restpath_second_match.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "second match does not hide the first value",
			Stages: []profile.Stage{
				{
					// control: only the first template matches, nothing on the X-Forwarded-Path header
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/users/evil"},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{920, 922},
							NonTriggeredRules: []int{921, 923},
						},
					},
				},
				{
					// a second, unrelated match (the forwarded path header) stores a second id value
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/users/evil",
							Headers: map[string]string{"X-Forwarded-Path": "/orders/1"},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{920, 921, 922, 923, 924},
						},
					},
				},
				{
					// the same value from two matches is stored once
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/users/1",
							Headers: map[string]string{"X-Forwarded-Path": "/orders/1"},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{920, 921, 923},
							NonTriggeredRules: []int{922, 924},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REQUEST_URI "@restpath /users/{id}" "id:920,phase:1,log,pass"
SecRule REQUEST_HEADERS:X-Forwarded-Path "@restpath /orders/{id}" "id:921,phase:1,log,pass"
SecRule ARGS_PATH:id "@streq evil" "id:922,phase:1,log,pass"
SecRule ARGS_PATH:id "@streq 1" "id:923,phase:1,log,pass"
SecRule &ARGS_PATH:id "@gt 1" "id:924,phase:1,log,pass"
`,
})

// Query arguments over SecArgumentsLimit must not stop @restpath storing ARGS_PATH.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "@restpath stores path arguments when query arguments reach the limit",
		Enabled:     true,
		Name:        "restpath_args_limit.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "query arguments over the limit do not stop path arguments",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input:  profile.StageInput{URI: "/users/1?a=1&b=2&c=3"},
					Output: profile.ExpectedOutput{TriggeredRules: []int{926}},
				},
			}},
		},
	},
	Rules: `
SecArgumentsLimit 2
SecRule REQUEST_URI "@restpath /users/{id}" "id:925,phase:1,pass,nolog"
SecRule ARGS_PATH:id "@streq 1" "id:926,phase:1,log,pass"
`,
})

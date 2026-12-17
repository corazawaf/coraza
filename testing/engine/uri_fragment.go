// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "A raw # in the request URI keeps the query and sets URI_PARSE_ERROR",
		Enabled:     true,
		Name:        "uri_fragment.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "uri fragment",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/search?lang=en#&q=ATTACK"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{9301, 9302, 9303},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/search#x?q=ATTACK"},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{9301, 9302, 9304},
							NonTriggeredRules: []int{9303},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/search?lang=en&q=ATTACK"},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{9301},
							NonTriggeredRules: []int{9302, 9303},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule ARGS_GET:q "@streq ATTACK" "id:9301, phase:1, log, t:none"
SecRule URI_PARSE_ERROR "@eq 1" "id:9302, phase:1, log, t:none"
SecRule QUERY_STRING "@streq lang=en#&q=ATTACK" "id:9303, phase:1, log, t:none"
SecRule REQUEST_FILENAME "@streq /search" "id:9304, phase:1, log, t:none"
`,
})

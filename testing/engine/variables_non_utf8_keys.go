// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

// Names are windows-1251 bytes: \xf2\xe5\xea\xf1\xf2 is excluded, \xeb\xee\xe3\xe8\xed has the same length.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Exclusion of a non-UTF-8 argument name does not exempt other such names",
		Enabled:     true,
		Name:        "variables_with_non_utf8_keys.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "non_utf8_keys",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/?%F2%E5%EA%F1%F2=select",
							Method: "GET",
						},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{9301},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/?%EB%EE%E3%E8%ED=select",
							Method: "GET",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{9301},
						},
					},
				},
			},
		},
	},
	Rules: "SecRule ARGS|!ARGS:\xf2\xe5\xea\xf1\xf2 \"@rx select\" \"id:9301,phase:1,pass,log\"\n",
})

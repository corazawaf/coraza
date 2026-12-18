// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "corazawaf",
		Description: "Matched variable name of an element with an empty key",
		Enabled:     true,
		Name:        "match_empty_key.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "empty argument name keeps the colon",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							DestAddr: "127.0.0.1",
							Method:   "GET",
							URI:      "/?=12345",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								7101,
								7102,
							},
						},
					},
				},
			},
		},
	},
	Rules: `
# An argument with an empty name is still an element of its collection
SecRule ARGS_GET "@streq 12345" "chain, id:7101, log, phase:1"
  SecRule MATCHED_VAR_NAME "@streq ARGS_GET:" ""

# The count of a collection has no key to name
SecRule &ARGS_GET "@eq 1" "chain, id:7102, log, phase:1"
  SecRule MATCHED_VAR_NAME "@streq ARGS_GET" ""
`,
})

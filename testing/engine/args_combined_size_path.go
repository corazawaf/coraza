// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "ARGS_COMBINED_SIZE counts path parameters",
		Enabled:     true,
		Name:        "args_combined_size_path.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "args combined size includes ARGS_PATH",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/users/0123456789/notes/1?a=b",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								9163001,
								9163002,
							},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRuleEngine On
SecRule REQUEST_FILENAME "@restpath /users/{user}/notes/{note}" "id:9163001,phase:1,pass,log"
# user + 0123456789 + note + 1 + a + b
SecRule ARGS_COMBINED_SIZE "@eq 21" "id:9163002,phase:1,pass,log"
`,
})

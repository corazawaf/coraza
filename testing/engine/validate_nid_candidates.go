// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "@validateNid finds a valid ID after many invalid ones",
		Enabled:     true,
		Name:        "validate_nid_candidates.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "valid ID alone is found",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?q=457-55-5462", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{823},
						Interruption:   &profile.ExpectedInterruption{RuleID: 823, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "valid ID after ten invalid ones is found",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?q=000-00-0000%20000-00-0000%20000-00-0000%20000-00-0000%20000-00-0000%20000-00-0000%20000-00-0000%20000-00-0000%20000-00-0000%20000-00-0000%20457-55-5462", Method: "GET"},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{823},
						Interruption:   &profile.ExpectedInterruption{RuleID: 823, Action: "deny", Status: 403},
					},
				},
			}},
		},
		{
			Title: "only invalid IDs are not matched",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{URI: "/?q=000-00-0000%20000-00-0000", Method: "GET"},
					Output: profile.ExpectedOutput{
						NonTriggeredRules: []int{823},
					},
				},
			}},
		},
	},
	Rules: `
SecRule ARGS:q "@validateNid us \d{3}-\d{2}-\d{4}" "id:823,phase:1,log,deny,status:403"
`,
})

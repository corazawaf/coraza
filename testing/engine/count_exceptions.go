// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "A key exclusion does not lower the count of a collection",
		Enabled:     true,
		Name:        "count_exceptions.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "count with key exclusions",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/api/count?id=1&id=2&id=3&other=4",
						},
						Output: profile.ExpectedOutput{
							// 9381 and 9382 lose ARGS:id and ARGS:/^i/ by ctl, 9383 by negation:
							// the count stays 4. 9384 loses the whole ARGS: the count is 0.
							// 9385 counts the excluded key itself: 0.
							TriggeredRules:    []int{9380, 9381, 9382, 9383, 9385},
							NonTriggeredRules: []int{9384},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRuleEngine On
SecAction "id:9380,phase:1,pass,log,ctl:ruleRemoveTargetById=9381;ARGS:id,ctl:ruleRemoveTargetById=9382;ARGS:/^i/,ctl:ruleRemoveTargetById=9384;ARGS,ctl:ruleRemoveTargetById=9385;ARGS:id"
SecRule &ARGS "@eq 4" "id:9381,phase:2,pass,log"
SecRule &ARGS "@eq 4" "id:9382,phase:2,pass,log"
SecRule &ARGS|!ARGS:id "@eq 4" "id:9383,phase:2,pass,log"
SecRule &ARGS "@eq 4" "id:9384,phase:2,pass,log"
SecRule &ARGS:id "@eq 0" "id:9385,phase:2,pass,log"
`,
})

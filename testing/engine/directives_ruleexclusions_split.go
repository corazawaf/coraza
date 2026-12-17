// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "An exclusion on ARGS_NAMES keeps ARGS inspected and the reverse",
		Enabled:     true,
		Name:        "SecRuleUpdateTargetArgsNames.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "SecRuleUpdateTargetArgsNames",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/index.php?t1=aaa&t2=bbb",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/x-www-form-urlencoded",
							},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{70, 71, 72},
						},
					},
				},
			},
		},
	},
	Rules: `
# The name exclusion must not hide the value ARGS:t1
SecRule ARGS_NAMES|ARGS "@rx aaa" "id:70,phase:1,log"
SecRuleUpdateTargetById 70 "!ARGS_NAMES:/^t1/"

# The value exclusion must not hide the name t1
SecRule ARGS_NAMES|ARGS "@rx t1" "id:71,phase:1,log"
SecRuleUpdateTargetById 71 "!ARGS:/^t1/"

# A rule with only ARGS is not affected by a name exclusion
SecRule ARGS "@rx aaa" "id:72,phase:1,log"
SecRuleUpdateTargetById 72 "!ARGS_NAMES:t1"
`,
})

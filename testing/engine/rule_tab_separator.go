// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

// A tab between the targets and the operator separates them, like a space.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Tab between rule targets and operator",
		Enabled:     true,
		Name:        "rule_tab_separator.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "tab separated rules match like the space form",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?q=attack"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{880, 881, 882, 883, 884},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?q%09=attack"},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{880, 881, 882, 883},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule ARGS:q` + "\t" + `"@streq attack" "id:880,phase:1,log,pass"
SecRule ARGS:q` + "\t" + ` "@streq attack" "id:881,phase:1,log,pass"
SecRule ARGS:q "@streq attack" ` + "\t" + `"id:882,phase:1,log,pass"
SecRule ARGS:q` + "\t" + `\
  "@streq attack" "id:883,phase:1,log,pass"
SecRule ARGS|!ARGS:safe` + "\t" + `"@streq attack" "id:884,phase:1,log,pass"
`,
})

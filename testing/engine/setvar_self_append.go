// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "setvar appending to its own variable keeps the same values",
		Enabled:     true,
		Name:        "setvar_self_append.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "setvar self append",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "GET",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{809, 811, 813},
						},
					},
				},
			},
		},
	},
	Rules: `
SecAction "id:808,phase:1,pass,nolog,setvar:tx.x=a,setvar:'tx.x=%{tx.x}b',setvar:'TX.X=%{tx.x}-c'"
SecRule TX:x "@streq ab-c" "id:809,phase:1,pass,log"
SecAction "id:810,phase:1,pass,nolog,setvar:tx.n=-5,setvar:'tx.n=%{tx.n}0'"
SecRule TX:n "@streq -50" "id:811,phase:1,pass,log"
SecAction "id:812,phase:1,pass,nolog,setvar:'tx.m=%{tx.m}z'"
SecRule TX:m "@streq z" "id:813,phase:1,pass,log"
`,
})

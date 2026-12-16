// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "setenv appending to its own variable keeps the same values",
		Enabled:     true,
		Name:        "setenv_self_append.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "setenv self append",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/?item=a&item=b&item=c",
							Method: "GET",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{809, 811},
						},
					},
				},
			},
		},
	},
	Rules: `
SecAction "id:807,phase:1,pass,nolog,setenv:zitems=:"
SecRule ARGS_GET:item "@rx ." "id:808,phase:1,pass,nolog,setenv:zitems=%{ENV.zitems}[%{MATCHED_VAR}]"
SecRule ENV:zitems "@streq :[a][b][c]" "id:809,phase:1,pass,log"
SecAction "id:810,phase:1,pass,nolog,setenv:zk=a,setenv:'ZK=%{env.zk}b'"
SecRule ENV:zk "@streq ab" "id:811,phase:1,pass,log"
`,
})

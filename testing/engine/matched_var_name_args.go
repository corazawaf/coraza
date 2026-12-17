// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Matched names of ARGS and ARGS_NAMES do not depend on the source",
		Enabled:     true,
		Name:        "matched_var_name_args.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "matched_var_name_args",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							URI:    "/test.php?id=12345",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{181001},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "POST",
							URI:    "/transfer?account=1001",
							Headers: map[string]string{
								"content-type": "application/x-www-form-urlencoded",
							},
							Data: "account=2002",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{181003},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "POST",
							URI:    "/transfer?account=1001",
							Headers: map[string]string{
								"content-type": "application/x-www-form-urlencoded",
							},
							Data: "other=2002",
						},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{181003},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On

SecRule ARGS "12345" "chain,block,id:181001,log,phase:2"
  SecRule MATCHED_VAR_NAME "@streq ARGS:id" "chain"
  SecRule MATCHED_VARS_NAMES "@streq ARGS:id" ""

SecRule ARGS_NAMES "@rx ." "id:181002,phase:2,pass,nolog,setvar:'TX.paramcounter_%{MATCHED_VAR_NAME}=+1'"
SecRule TX:/paramcounter_.*/ "@gt 1" "id:181003,phase:2,pass,log"
`,
})

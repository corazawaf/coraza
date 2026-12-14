// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import "github.com/corazawaf/coraza/v3/testing/profile"

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Macros on later-ready variables see their values under multiphase evaluation",
		Enabled:     true,
		Name:        "multiphase_macros.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "macrosReadReadyVariables",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/login",
							Method:  "POST",
							Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded", "X-User": "root"},
							Data:    "username=root&password=x",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{2, 4, 5, 21},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule REQUEST_FILENAME "@streq /login" "id:1, phase:2, pass, log, setvar:tx.user=%{ARGS_POST.username}"
SecRule TX:user "@streq root" "id:2, phase:2, pass, log"
SecRule REQUEST_FILENAME "@streq /login" "id:3, phase:2, pass, log, chain"
	SecRule REQUEST_METHOD "@streq POST" "setvar:tx.chain_user=%{ARGS_POST.username}"
SecRule TX:chain_user "@streq root" "id:4, phase:2, pass, log"
SecRule REQUEST_HEADERS:X-User "@streq %{ARGS_POST.username}" "id:5, phase:2, pass, log"
SecAction "id:20, phase:2, pass, nolog, setvar:tx.login_path=/login"
SecRule REQUEST_FILENAME "@streq %{tx.login_path}" "id:21, phase:2, pass, log"
`,
})

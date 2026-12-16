// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "corazawaf",
		Description: "Argument names are also found under the name a PHP backend gives them",
		Enabled:     true,
		Name:        "php_arg_names.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "php argument names",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?user_id=1"},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{9001, 9002},
							NonTriggeredRules: []int{9003},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?user.id=1"},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{9001, 9002},
							NonTriggeredRules: []int{9003},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?%20user+id=1"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{9001, 9002},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?user%5Bid=1"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{9001, 9002},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?user[id]=1"},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{9001, 9002},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/",
							Method:  "POST",
							Headers: map[string]string{"content-type": "application/x-www-form-urlencoded"},
							Data:    "user.id=1",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{9001, 9002},
							NonTriggeredRules: []int{9003},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/",
							Method:  "POST",
							Headers: map[string]string{"content-type": "multipart/form-data; boundary=b"},
							Data:    "--b\r\nContent-Disposition: form-data; name=\"user.id\"\r\n\r\n1\r\n--b--\r\n",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{9001, 9002},
							NonTriggeredRules: []int{9003},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule ARGS:user_id "@eq 1" "id:9001, phase:2, log"
SecRule ARGS_NAMES "@streq user_id" "id:9002, phase:2, log"
SecRule ARGS "@eq 1" "id:9003, phase:2, log, chain"
  SecRule &ARGS "@gt 1" ""
`,
})

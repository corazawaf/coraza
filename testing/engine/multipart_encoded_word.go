// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Description: "Multipart names written as encoded-words are rejected",
		Enabled:     true,
		Name:        "multipart_encoded_word.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "encoded-word field name raises the strict error",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test.php",
							Headers: map[string]string{
								"Host":         "www.example.com",
								"Content-Type": "multipart/form-data; boundary=--0000",
							},
							Data: `
----0000
Content-Disposition: form-data; name="=?UTF-8?B?aWQ=?="

7 OR 1
----0000--
`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{200003},
							NonTriggeredRules: []int{200002},
							Interruption: &profile.ExpectedInterruption{
								RuleID: 200003,
								Action: "deny",
								Status: 400,
							},
						},
					},
				},
			},
		},
		{
			Title: "plain field name is not flagged",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test.php",
							Headers: map[string]string{
								"Host":         "www.example.com",
								"Content-Type": "multipart/form-data; boundary=--0000",
							},
							Data: `
----0000
Content-Disposition: form-data; name="id"

7
----0000--
`,
						},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{200002, 200003},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule REQBODY_ERROR "!@eq 0" \
  "id:'200002', phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body.'"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" \
  "id:'200003',phase:2,t:none,log,deny,status:400,msg:'Multipart request body failed strict validation.'"
`,
})

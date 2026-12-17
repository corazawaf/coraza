// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Multipart boundary text that the reader does not frame as a delimiter",
		Enabled:     true,
		Name:        "multipart_boundary_text.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "delimiter inside a line is flagged",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/upload",
							Method: "POST",
							Headers: map[string]string{
								"Content-Type": "multipart/form-data; boundary=bnd7f3a91c",
							},
							Data: "--bnd7f3a91c\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\nPNG--bnd7f3a91c\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\nhello\r\n--bnd7f3a91c--\r\n",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{222003},
							Interruption: &profile.ExpectedInterruption{
								Status: 400,
								RuleID: 222003,
								Action: "deny",
							},
						},
					},
				},
			},
		},
		{
			Title: "delimiter after a bare line feed in a CRLF body is flagged",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/upload",
							Method: "POST",
							Headers: map[string]string{
								"Content-Type": "multipart/form-data; boundary=bnd7f3a91c",
							},
							Data: "--bnd7f3a91c\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\nPNG\n--bnd7f3a91c\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\nhello\r\n--bnd7f3a91c--\r\n",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{222003},
							Interruption: &profile.ExpectedInterruption{
								Status: 400,
								RuleID: 222003,
								Action: "deny",
							},
						},
					},
				},
			},
		},
		{
			Title: "delimiter inside the epilogue is flagged",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/upload",
							Method: "POST",
							Headers: map[string]string{
								"Content-Type": "multipart/form-data; boundary=bnd7f3a91c",
							},
							Data: "--bnd7f3a91c\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--bnd7f3a91c--\r\nx--bnd7f3a91c\r\n",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{222003},
							Interruption: &profile.ExpectedInterruption{
								Status: 400,
								RuleID: 222003,
								Action: "deny",
							},
						},
					},
				},
			},
		},
		{
			Title: "well-formed two part body is not flagged",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/upload",
							Method: "POST",
							Headers: map[string]string{
								"Content-Type": "multipart/form-data; boundary=bnd7f3a91c",
							},
							Data: "--bnd7f3a91c\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--bnd7f3a91c\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n--bnd7f3a91c--\r\n",
						},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{222003},
						},
					},
				},
			},
		},
		{
			Title: "empty form is not flagged",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/upload",
							Method: "POST",
							Headers: map[string]string{
								"Content-Type": "multipart/form-data; boundary=bnd7f3a91c",
							},
							Data: "--bnd7f3a91c--\r\n",
						},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{222003},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQBODY_ERROR "!@eq 0" \
    "id:222002,phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body.'"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" \
    "id:222003,phase:2,t:none,log,deny,status:400,msg:'Multipart request body failed strict validation.'"
`,
})

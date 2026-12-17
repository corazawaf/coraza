// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// XML currently disabled on TinyGo
//go:build !tinygo

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Text cut by markup inside an XML element is inspected joined",
		Enabled:     true,
		Name:        "postxml_joined_text.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "payload cut by an empty element",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/xml",
							},
							Data: `<post><comment>&lt;scr<x/>ipt&gt;al<x/>ert(1)</comment></post>`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{809},
						},
					},
				},
			},
		},
		{
			Title: "words cut by a comment or CDATA at a space",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/xml",
							},
							Data: `<post><comment>union <!--x-->select</comment></post>`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{810},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/xml",
							},
							Data: `<post><comment>union <![CDATA[select]]></comment></post>`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{810},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:content-type "application/xml" "id:808,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule XML:/* "<script>alert" "id:809,phase:2,pass,log"
SecRule XML:/* "union select" "id:810,phase:2,pass,log"
`,
})

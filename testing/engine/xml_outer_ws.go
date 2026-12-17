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
		Description: "XML text keeps a leading line break for rules",
		Enabled:     true,
		Name:        "xmlouterws.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "xmlouterws",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/",
							Method:  "POST",
							Headers: map[string]string{"content-type": "application/xml"},
							Data:    "<log><name>\nenv</name></log>",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{2401},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/",
							Method:  "POST",
							Headers: map[string]string{"content-type": "application/xml"},
							Data:    "<log><name>env</name></log>",
						},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{2401},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:content-type "application/xml" "id:2400,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule XML:/* "@rx [\n\r;]\s*env$" "id:2401,phase:2,log,block"
`,
})

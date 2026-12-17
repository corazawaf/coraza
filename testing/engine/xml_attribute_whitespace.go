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
		Description: "XML attribute values are matched with white space normalized to spaces",
		Enabled:     true,
		Name:        "xmlattributewhitespace.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "xmlattributewhitespace",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/",
							Method:  "POST",
							Headers: map[string]string{"content-type": "application/xml"},
							Data:    "<login user=\"x' or 1=1--\na\"/>",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{901, 902, 903},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/",
							Method:  "POST",
							Headers: map[string]string{"content-type": "application/xml"},
							Data:    "<login user=\"x' or 1=1--&#10;a\"/>",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{902},
							NonTriggeredRules: []int{901, 903},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:content-type "application/xml" "id:900,phase:1,pass,ctl:requestBodyProcessor=XML"
SecRule XML://@* "@contains 1=1-- a" "id:901,phase:2,log"
SecRule XML://@* "@rx 1=1--\na" "id:902,phase:2,log"
SecRule &XML://@* "@eq 2" "id:903,phase:2,log"
`,
})

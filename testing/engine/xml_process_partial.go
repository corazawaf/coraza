// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// XML currently disabled on TinyGo
//go:build !tinygo

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

// SecRequestBodyLimit 40 cuts the first body inside its text. The other two
// are ended by the client below the limit, inside an entity reference and
// inside a start tag, and must be rejected.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "an XML body cut by ProcessPartial is inspected, one the client leaves unfinished is rejected",
		Enabled:     true,
		Name:        "xml_process_partial.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "a body cut inside its text by the limit is inspected, not rejected",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/upload",
							Method: "POST",
							Headers: map[string]string{
								"Content-Type": "application/xml",
							},
							Data: "<a><b>XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX</b></a>",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{200100, 200101},
							NonTriggeredRules: []int{200002},
						},
					},
				},
			},
		},
		{
			Title: "a body the client ends inside an entity reference is rejected",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/upload",
							Method: "POST",
							Headers: map[string]string{
								"Content-Type": "application/xml",
							},
							Data: "<a><b>payload &",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{200002},
							NonTriggeredRules: []int{200100, 200102},
							Interruption: &profile.ExpectedInterruption{
								Status: 400,
								RuleID: 200002,
								Action: "deny",
							},
						},
					},
				},
			},
		},
		{
			Title: "a body the client ends inside a start tag is rejected",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/upload",
							Method: "POST",
							Headers: map[string]string{
								"Content-Type": "application/xml",
							},
							Data: `<a><b c="payload"`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{200002},
							NonTriggeredRules: []int{200100, 200103},
							Interruption: &profile.ExpectedInterruption{
								Status: 400,
								RuleID: 200002,
								Action: "deny",
							},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 40
SecRequestBodyLimitAction ProcessPartial
SecRule REQUEST_HEADERS:content-type "application/xml" "id:200099,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule INBOUND_DATA_ERROR "@eq 1" "id:200100,phase:2,t:none,log,pass"
SecRule XML:/* "@rx ^X{34}$" "id:200101,phase:2,t:none,log,pass"
SecRule XML:/* "@contains payload" "id:200102,phase:2,t:none,log,pass"
SecRule XML://@* "@contains payload" "id:200103,phase:2,t:none,log,pass"
SecRule REQBODY_ERROR "!@eq 0" \
    "id:'200002',phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body.'"
`,
})

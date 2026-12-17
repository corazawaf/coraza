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
		Description: "An XML DOCTYPE internal subset is a body error, not an uninspected body",
		Enabled:     true,
		Name:        "xml_doctype.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "doctype with a quoted processing instruction",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/index.php",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/xml",
							},
							Data: "<?xml version=\"1.0\"?>\n<!DOCTYPE lookup [<?x \"?>]>\n<lookup><user>1' UNION SELECT 1</user></lookup>\n<?x \"> ?>\n",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{809},
							NonTriggeredRules: []int{810},
						},
					},
				},
			},
		},
		{
			Title: "plain document is still inspected",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/index.php",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/xml",
							},
							Data: "<lookup><user>1' UNION SELECT 1</user></lookup>",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{810},
							NonTriggeredRules: []int{809},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:content-type "application/xml" "id:808,phase:1,pass,log,ctl:requestBodyProcessor=XML"
SecRule REQBODY_ERROR "!@eq 0" "id:809,phase:2,pass,log"
SecRule XML:/* "UNION" "id:810,phase:2,pass,log"
`,
})

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !tinygo

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "A match is reported under the variable the rule was written with",
		Enabled:     true,
		Name:        "postxmlmatchnames.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "postxmlmatchnames",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/index.php",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/xml",
							},
							Data: `<?xml version="1.0"?><xml><Cs7QAF attribute_name="attribute_value">test123</Cs7QAF></xml>`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{602, 603},
							NonTriggeredRules: []int{604},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:content-type "application/xml" "id:600, phase:1, pass, log, ctl:requestBodyProcessor=XML"
SecRule XML:/* "test123" "id:602, phase:2, pass, log, chain"
  SecRule MATCHED_VAR_NAME "@streq XML:/*"
SecRule REQUEST_XML:/* "test123" "id:603, phase:2, pass, log, chain"
  SecRule MATCHED_VAR_NAME "@streq REQUEST_XML:/*"
SecRule XML:/* "test123" "id:604, phase:2, pass, log, chain"
  SecRule MATCHED_VARS_NAMES "@beginsWith REQUEST_XML"
`,
})

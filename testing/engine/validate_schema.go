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
		Description: "@validateSchema refuses a document with more values than SecArgumentsLimit",
		Enabled:     true,
		Name:        "validate_schema.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "array wider than the arguments limit is a violation",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{
						Method:  "POST",
						URI:     "/",
						Headers: map[string]string{"Content-Type": "application/json"},
						Data:    "[1,2,3,4]",
					},
					Output: profile.ExpectedOutput{TriggeredRules: []int{1}},
				},
			}},
		},
	},
	Rules: `
SecRuleEngine On
SecRequestBodyAccess On
SecArgumentsLimit 3
SecAction "id:2,phase:1,pass,nolog,ctl:forceRequestBodyVariable=On"
SecRule REQUEST_BODY "@validateSchema validate_schema_array.json" "id:1,phase:2,pass,log"
`,
})

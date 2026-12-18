// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

func dispositionStage(disposition string) profile.Stage {
	return profile.Stage{
		Stage: profile.SubStage{
			Input: profile.StageInput{
				URI: "/test.php?id=1",
				Headers: map[string]string{
					"Host":         "www.example.com",
					"Content-Type": "multipart/form-data; boundary=--0000",
				},
				Data: "\n----0000\nContent-Disposition: " + disposition + "\n\nx\n----0000--\n",
			},
			Output: profile.ExpectedOutput{
				TriggeredRules: []int{200003},
				Interruption: &profile.ExpectedInterruption{
					RuleID: 200003,
					Action: "deny",
					Status: 400,
				},
			},
		},
	}
}

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Content-Disposition spellings read differently by other parsers set MULTIPART_STRICT_ERROR",
		Enabled:     true,
		Name:        "multipart_disposition.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "multipart disposition spellings",
			Stages: []profile.Stage{
				dispositionStage(`form-data; name="q"; FILENAME="a.txt"`),
				dispositionStage(`form-data; name="q"; filename ="a.txt"`),
				dispositionStage(`form-data; name="id"; name*=utf-8''note`),
				dispositionStage(`attachment; name="id"`),
			},
		},
	},
	Rules: `
SecRuleEngine On
SecRequestBodyAccess On
SecRule MULTIPART_STRICT_ERROR "!@eq 0" \
  "id:200003, phase:2,t:none,log,deny,status:400,msg:'Multipart request body failed strict validation'"
`,
})

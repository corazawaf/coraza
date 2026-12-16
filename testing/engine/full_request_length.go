// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"strings"

	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "corazawaf",
		Description: "FULL_REQUEST_LENGTH counts header lines and the buffered body",
		Enabled:     true,
		Name:        "full_request_length.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "full_request_length",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/index.php",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/x-www-form-urlencoded",
							},
							Data: "a=" + strings.Repeat("A", 1200),
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								1,
							},
							NonTriggeredRules: []int{
								2,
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
SecRule FULL_REQUEST_LENGTH "@gt 1200" "id:1,phase:2,pass,log"
SecRule FULL_REQUEST_LENGTH "@gt 2000" "id:2,phase:2,pass,log"
`,
})

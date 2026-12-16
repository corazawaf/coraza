// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Test that html responses are buffered when no response MIME type is configured",
		Enabled:     true,
		Name:        "response_default_mime.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "response_default_mime",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test.php?id=12345",
						},
						Output: profile.ExpectedOutput{
							Headers: map[string]string{
								"content-type": "text/html",
							},
							Data:           `<?php echo "Hello World!\n" ?>`,
							TriggeredRules: []int{953121},
						},
					},
				},
			},
		},
	},
	Rules: `
SecResponseBodyAccess On
SecRule RESPONSE_BODY "@rx <\?(?:=|php)?\s+" \
  "id:953121,\
  phase:4,\
  block,\
  capture,\
  log"
`,
})

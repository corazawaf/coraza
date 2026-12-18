// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Test that repeated SecResponseBodyMimeType directives add up",
		Enabled:     true,
		Name:        "response_mimetypes.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "response_mimetypes",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test.php?id=12345",
						},
						Output: profile.ExpectedOutput{
							Headers: map[string]string{
								"content-type": "first/mime",
							},
							Data:           `<?php echo "Hello World!\n" ?>`,
							TriggeredRules: []int{953130},
						},
					},
				},
			},
		},
	},
	Rules: `
SecResponseBodyAccess On
SecResponseBodyMimeType first/mime
SecResponseBodyMimeType second/mime
SecRule RESPONSE_BODY "@rx <\?(?:=|php)?\s+" \
  "id:953130,\
  phase:4,\
  block,\
  capture,\
  log"
`,
})

// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "jptosso",
		Description: "Test if the response action works",
		Enabled:     true,
		Name:        "response.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "response",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test.php?id=12345",
						},
						Output: profile.ExpectedOutput{
							Headers: map[string]string{
								"content-type": "secret/mime",
							},
							Data:           `<?php echo "Hello World!\n" ?>`,
							TriggeredRules: []int{953120},
						},
					},
				},
			},
		},
		{
			Title: "response content type is matched as a media type",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test.php?id=12345",
						},
						Output: profile.ExpectedOutput{
							Headers: map[string]string{
								"content-type": "Secret/MIME ; charset=utf-8",
							},
							Data:           `<?php echo "Hello World!\n" ?>`,
							TriggeredRules: []int{953120},
						},
					},
				},
			},
		},
		{
			Title: "response body with a body processor selected",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test.xml",
						},
						Output: profile.ExpectedOutput{
							Headers: map[string]string{
								"content-type": "application/xml",
							},
							Data:           `<error>sql syntax</error>`,
							TriggeredRules: []int{953131, 953132},
						},
					},
				},
			},
		},
	},
	Rules: `
SecResponseBodyAccess On
SecResponseBodyMimeType secret/mime
SecRule RESPONSE_BODY "@rx <\?(?:=|php)?\s+" \
  "id:953120,\
  phase:4,\
  block,\
  capture,\
  log"
SecRule RESPONSE_HEADERS:content-type "application/xml" \
  "id:953130,phase:3,pass,nolog,ctl:forceResponseBodyVariable=on,ctl:responseBodyProcessor=XML"
SecRule RESPONSE_BODY "@contains sql syntax" "id:953131,phase:4,pass,log"
SecRule RESPONSE_CONTENT_LENGTH "@eq 25" "id:953132,phase:4,pass,log"
`,
})

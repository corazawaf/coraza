// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "MULTIPART_STRICT_ERROR when the boundary has more than one reading",
		Enabled:     true,
		Name:        "multipart_boundary.yaml",
	},
	Tests: []profile.Test{
		{
			// Framed with --B the body is one file part; framed with --A" it is one field.
			Title: "boundary hidden in another Content-Type parameter raises MULTIPART_STRICT_ERROR",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/upload",
							Method: "POST",
							Headers: map[string]string{
								"Host":         "www.example.com",
								"Content-Type": `multipart/form-data; type="boundary=A"; boundary=B`,
							},
							Data: `
--B
Content-Disposition: form-data; name="avatar"; filename="a.png"

--A"
Content-Disposition: form-data; name="comment"

<script>alert(document.cookie)</script>
--A"--

--B--
`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{970003},
							NonTriggeredRules: []int{970002},
						},
					},
				},
			},
		},
		{
			Title: "a plain boundary leaves MULTIPART_STRICT_ERROR unset",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/upload",
							Method: "POST",
							Headers: map[string]string{
								"Host":         "www.example.com",
								"Content-Type": `multipart/form-data; charset=utf-8; boundary=B`,
							},
							Data: `
--B
Content-Disposition: form-data; name="comment"

hello
--B--
`,
						},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{970002, 970003},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecRule REQBODY_ERROR "!@eq 0" "id:970002,phase:2,t:none,log,deny,status:400"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:970003,phase:2,t:none,log,deny,status:400"
`,
})

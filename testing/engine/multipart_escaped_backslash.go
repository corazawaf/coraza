// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "A quoted multipart parameter closed right after an escaped backslash is flagged",
		Enabled:     true,
		Name:        "multipart_escaped_backslash.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "part header closes a quoted value after an escaped backslash",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test.php",
							Headers: map[string]string{
								"Host":         "www.example.com",
								"Content-Type": "multipart/form-data; boundary=--0000",
							},
							Data: `
----0000
Content-Disposition: form-data; name="comment"; x="\\"; filename="a.txt"

payload
----0000--
`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{7002},
							NonTriggeredRules: []int{7003},
						},
					},
				},
			},
		},
		{
			Title: "part header with an escaped backslash and an escaped quote is not flagged",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test.php",
							Headers: map[string]string{
								"Host":         "www.example.com",
								"Content-Type": "multipart/form-data; boundary=--0000",
							},
							Data: `
----0000
Content-Disposition: form-data; name="comment"; filename="a\\\"b.txt"

payload
----0000--
`,
						},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{7002, 7003},
						},
					},
				},
			},
		},
		{
			Title: "content type closes a quoted value after an escaped backslash",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test.php",
							Headers: map[string]string{
								"Host":         "www.example.com",
								"Content-Type": `multipart/form-data; boundary=--0000; x="\\"; y="; boundary=B; z="`,
							},
							Data: `
----0000
Content-Disposition: form-data; name="comment"

payload
----0000--
`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{7002},
							NonTriggeredRules: []int{7003},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:7002,phase:2,t:none,log"
SecRule REQBODY_ERROR "!@eq 0" "id:7003,phase:2,t:none,log"
`,
})

// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Edge SP/HTAB of a header value is not part of the value",
		Enabled:     true,
		Name:        "headers_padding.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "padded headers",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Method: "GET",
							Headers: map[string]string{
								"User-Agent":     " () { :; }; echo",
								"X-Role":         "admin\t",
								"X-Original-URL": "\t/admin/users",
							},
						},
						Output: profile.ExpectedOutput{
							Headers: map[string]string{
								"Content-Type": " text/secret ",
								"X-Served-By":  "\tbackend ",
							},
							TriggeredRules: []int{9167010, 9167011, 9167012, 9167013, 9167014},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REQUEST_HEADERS:User-Agent "@rx ^\(\s*\)\s+\{" "id:9167010,phase:1,t:none,log"
SecRule REQUEST_HEADERS:X-Role "@streq admin" "id:9167011,phase:1,t:none,log"
SecRule REQUEST_HEADERS:X-Original-URL "@beginsWith /admin" "id:9167012,phase:1,t:none,log"
SecRule RESPONSE_CONTENT_TYPE "@streq text/secret" "id:9167013,phase:3,t:none,log"
SecRule RESPONSE_HEADERS:X-Served-By "@rx ^backend$" "id:9167014,phase:3,t:none,log"
`,
})

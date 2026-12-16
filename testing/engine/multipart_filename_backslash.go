// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "a plain filename next to filename* keeps a backslash that is not an escape",
		Enabled:     true,
		Name:        "multipart_filename_backslash.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "backslash before an ordinary character stays visible to rules",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/upload",
							Method: "POST",
							Headers: map[string]string{
								"Content-Type": "multipart/form-data; boundary=a",
							},
							Data: "--a\nContent-Disposition: form-data; name=\"f\"; filename=\"-\\.htaccess\"; filename*=UTF-8''notes.txt\n" +
								"Content-Type: text/plain\n\nx\n--a--\n",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{100},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRuleEngine On
SecRequestBodyAccess On
SecRule MULTIPART_FILENAME "@rx \x5c" "id:100,phase:2,t:none,log,pass"
`,
})

// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "FILES_SIZES keeps one size per uploaded file part",
		Enabled:     true,
		Name:        "multipart_files_sizes.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "a small part reusing the filename of a large part does not hide the large size",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/upload",
							Method: "POST",
							Headers: map[string]string{
								"Content-Type": "multipart/form-data; boundary=a",
							},
							Data: "--a\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"a.jpg\"\r\n\r\n" +
								"0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789\r\n" +
								"--a\r\nContent-Disposition: form-data; name=\"cover\"; filename=\"A.JPG\"\r\n\r\nxx\r\n--a--\r\n",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{100, 101},
							NonTriggeredRules: []int{102, 200003},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRuleEngine On
SecRequestBodyAccess On
SecRule FILES_SIZES "@gt 50" "id:100,phase:2,t:none,log,pass"
SecRule &FILES_SIZES "@eq 2" "id:101,phase:2,t:none,log,pass"
SecRule FILES_SIZES "@gt 200" "id:102,phase:2,t:none,log,pass"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:200003,phase:2,t:none,log,deny,status:400"
`,
})

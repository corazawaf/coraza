// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "uploaded file collections: one size per part, keyed by form field name",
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
		{
			// FILES, FILES_NAMES and FILES_SIZES are keyed by form field name,
			// so keyed selectors and exclusions name the part they mean.
			// See GHSA-5vmv-4mmm-v8qh.
			Title: "keyed selectors and exclusions use the form field name",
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
							TriggeredRules:    []int{110, 111, 112},
							NonTriggeredRules: []int{113, 114, 200003},
						},
					},
				},
			},
		},
		{
			// PHP files "avatar.file" under $_FILES['avatar_file'], so the
			// uploaded file collections also answer to that name, as ARGS do.
			// The alias is not counted: &FILES stays 1.
			Title: "keyed selectors also match the name PHP uses",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/upload",
							Method: "POST",
							Headers: map[string]string{
								"Content-Type": "multipart/form-data; boundary=a",
							},
							Data: "--a\r\nContent-Disposition: form-data; name=\"avatar.file\"; filename=\"a.jpg\"\r\n\r\nxx\r\n--a--\r\n",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{120, 121, 122, 123},
							NonTriggeredRules: []int{200003},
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
SecRule FILES:avatar "@streq a.jpg" "id:110,phase:2,t:none,log,pass"
SecRule FILES_NAMES:avatar "@streq avatar" "id:111,phase:2,t:none,log,pass"
SecRule FILES_SIZES:avatar "@gt 50" "id:112,phase:2,t:none,log,pass"
SecRule FILES_SIZES:cover "@gt 50" "id:113,phase:2,t:none,log,pass"
SecRule FILES|!FILES:cover "@streq A.JPG" "id:114,phase:2,t:none,log,pass"
SecRule FILES:avatar_file "@streq a.jpg" "id:120,phase:2,t:none,log,pass"
SecRule FILES_NAMES:avatar_file "@streq avatar.file" "id:121,phase:2,t:none,log,pass"
SecRule FILES_SIZES:avatar_file "@eq 2" "id:122,phase:2,t:none,log,pass"
SecRule &FILES "@eq 1" "id:123,phase:2,t:none,log,pass"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:200003,phase:2,t:none,log,deny,status:400"
`,
})

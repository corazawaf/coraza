// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !no_fs_access && !tinygo

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "jha-pravin",
		Description: "Test SecTmpSaveUploadedFiles populates FILES_TMPNAMES when enabled",
		Enabled:     true,
		Name:        "multipart_tmp_save_uploaded_files_on.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "multipart upload with SecTmpSaveUploadedFiles On",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/upload",
							Method: "POST",
							Headers: map[string]string{
								"Host":         "www.example.com",
								"Content-Type": "multipart/form-data; boundary=--0000",
							},
							Data: "----0000\r\n" +
								"Content-Disposition: form-data; name=\"file\"; filename=\"sample.txt\"\r\n" +
								"Content-Type: text/plain\r\n" +
								"\r\n" +
								"hello world\r\n" +
								"----0000--\r\n",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{101, 102},
							NonTriggeredRules: []int{103},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecTmpSaveUploadedFiles On
SecRule &FILES_TMPNAMES "@eq 1" "id:101,phase:2,log,pass"
SecRule FILES_TMPNAMES "@rx crzmp" "id:102,phase:2,log,pass"
SecRule &FILES_TMPNAMES "@eq 0" "id:103,phase:2,log,pass"
`,
})

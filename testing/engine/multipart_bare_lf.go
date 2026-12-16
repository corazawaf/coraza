// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

const bareLFPayload = "<script>alert(1)</script>"

func bareLFTest(title, body string, flagged bool) profile.Test {
	out := profile.ExpectedOutput{NonTriggeredRules: []int{200003}}
	if flagged {
		out = profile.ExpectedOutput{
			TriggeredRules: []int{200003},
			Interruption:   &profile.ExpectedInterruption{Status: 400, RuleID: 200003, Action: "deny"},
		}
	}
	return profile.Test{
		Title: title,
		Stages: []profile.Stage{{
			Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:     "/upload",
					Method:  "POST",
					Headers: map[string]string{"Content-Type": "multipart/form-data; boundary=B"},
					Data:    body,
				},
				Output: out,
			},
		}},
	}
}

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Part header and delimiter lines ending in a bare LF next to CRLF lines",
		Enabled:     true,
		Name:        "multipart_bare_lf.yaml",
	},
	Tests: []profile.Test{
		bareLFTest("bare LF part headers in a CRLF framed body",
			"--B\r\nX-Note: x\nContent-Disposition: form-data; name=\"avatar\"; filename=\"a.png\"\n\n\r\n"+
				"Content-Disposition: form-data; name=\"comment\"\r\n\r\n"+bareLFPayload+"\r\n--B--\r\n", true),
		bareLFTest("bare LF inside Content-Disposition hides a later filename",
			"--B\r\nContent-Disposition: form-data; name=\"note\"; filename=\"a.txt\"\n"+
				"X-Note: x; name=\"upload\"; filename=\"shell.jsp\"\r\n\r\nx\r\n--B--\r\n", true),
		bareLFTest("LF framed body with CRLF only in the content",
			"--B\nX-Note: x\nContent-Disposition: form-data; name=\"avatar\"; filename=\"a.png\"\n\n\r\n"+
				"Content-Disposition: form-data; name=\"comment\"\r\n\r\n"+bareLFPayload+"\n--B--\n", true),
		bareLFTest("LF framed body with a CRLF header block after the closing delimiter",
			"--B\nX-Note: x\nContent-Disposition: form-data; name=\"avatar\"; filename=\"a.png\"\n\nz\n--B--\n"+
				bareLFFiller()+"\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\n"+
				bareLFPayload+"\r\n--B--\r\n", true),
		bareLFTest("CRLF framed body with bare LF only in the content",
			"--B\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\nline1\nline2\r\n--B--\r\n", false),
		bareLFTest("LF framed body with LF only everywhere",
			"--B\nContent-Disposition: form-data; name=\"comment\"\n\nline1\nline2\n--B--\n", false),
	},
	Rules: `
SecRuleEngine On
SecRequestBodyAccess On
SecRule MULTIPART_STRICT_ERROR "!@eq 0" \
    "id:200003,phase:2,t:none,log,deny,status:400,msg:'Multipart request body failed strict validation.'"
`,
})

func bareLFFiller() string {
	b := make([]byte, 5000)
	for i := range b {
		b[i] = 'A'
	}
	return string(b)
}

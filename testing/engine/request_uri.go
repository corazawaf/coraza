// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "corazawaf",
		Description: "REQUEST_URI, REQUEST_FILENAME and REQUEST_BASENAME are percent-decoded once; REQUEST_URI_RAW and QUERY_STRING stay as sent",
		Enabled:     true,
		Name:        "request_uri_percent_decoded.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "decoded once, + and invalid escapes kept, raw variables as sent",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/d%20x/f%41+b.php?q=%41+b&r=%2526&s=%zz",
							Method: "GET",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{7101, 7102, 7103, 7104, 7105, 7106},
							LogContains:    `[uri "/d x/fA+b.php?q=A+b&r=%26&s=%zz"]`,
						},
					},
				},
			},
		},
		{
			// url.ParseRequestURI rejects the invalid escape in the path; the fallback
			// decodes the same way.
			Title: "an unparsable target is decoded the same way",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/a%zz/b%41.php?q=%41",
							Method: "GET",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{7131, 7132},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REQUEST_URI "@streq /d x/fA+b.php?q=A+b&r=%26&s=%zz" "id:7101,phase:1,log,pass,t:none"
SecRule REQUEST_URI "@streq /d x/fA+b.php?q=A+b&r=%26&s=%zz" "id:7102,phase:2,log,pass,t:none"
SecRule REQUEST_FILENAME "@streq /d x/fA+b.php" "id:7103,phase:1,log,pass,t:none"
SecRule REQUEST_BASENAME "@streq fA+b.php" "id:7104,phase:1,log,pass,t:none"
SecRule REQUEST_URI_RAW "@streq /d%20x/f%41+b.php?q=%41+b&r=%2526&s=%zz" "id:7105,phase:1,log,pass,t:none"
SecRule QUERY_STRING "@streq q=%41+b&r=%2526&s=%zz" "id:7106,phase:1,log,pass,t:none"

SecRule REQUEST_URI "@streq /a%zz/bA.php?q=A" "id:7131,phase:1,log,pass,t:none"
SecRule REQUEST_FILENAME "@streq /a%zz/bA.php" "id:7132,phase:1,log,pass,t:none"
`,
})

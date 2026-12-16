// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

// @pm and @validateNid capture the first match as TX.0 only, so they cannot
// replace the groups an earlier @rx stored in TX.1 to TX.9.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "@pm and @validateNid captures leave TX.1-9 alone",
		Enabled:     true,
		Name:        "pm_capture_first.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "two phrases or two numbers do not replace TX.1",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/guest/r?filter=0+union+select+1&ssn=457-55-5462+574-57-8065"},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{900, 901, 902},
							NonTriggeredRules: []int{903},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/guest/r?filter=0+union+1&ssn=457-55-5462"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{900, 901, 902},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/staff/r?filter=0+union+select+1&ssn=457-55-5462+574-57-8065"},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{902},
							NonTriggeredRules: []int{900, 901},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REQUEST_FILENAME "@rx ^/(guest|staff)/" "id:900,phase:1,log,pass,capture,chain"
  SecRule ARGS:filter "@pm union select" "capture,chain"
    SecRule TX:1 "@streq guest" ""
SecRule REQUEST_FILENAME "@rx ^/(guest|staff)/" "id:901,phase:1,log,pass,capture,chain"
  SecRule ARGS:ssn "@validateNid us \d{3}-\d{2}-\d{4}" "capture,chain"
    SecRule TX:1 "@streq guest" ""
SecRule ARGS:filter "@pm union select" "id:902,phase:1,log,pass,capture,chain"
  SecRule TX:0 "@streq union" ""
SecRule ARGS:filter "@pm union select" "id:903,phase:1,log,pass,capture,chain"
  SecRule TX:1 "@streq select" ""
`,
})

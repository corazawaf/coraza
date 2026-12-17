// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Tests that skip does not count SecMarkers",
		Enabled:     true,
		Name:        "skip_secmarker.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "skip does not count SecMarkers",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/skip_secmarker",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{7001, 7004},
							NonTriggeredRules: []int{7002, 7003},
						},
					},
				},
			},
		},
	},
	Rules: `
# A SecMarker is not a rule: skip:2 jumps over rules 7002 and 7003 only
SecRule REQUEST_URI "/skip_secmarker" "id:7001, phase:1, pass, log, skip:2"
SecMarker SKIP_MARKER_A
SecRule REQUEST_URI "/skip_secmarker" "id:7002, phase:1, pass, log"
SecMarker SKIP_MARKER_B
SecRule REQUEST_URI "/skip_secmarker" "id:7003, phase:1, pass, log"
SecRule REQUEST_URI "/skip_secmarker" "id:7004, phase:1, pass, log"
`,
})

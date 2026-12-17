// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Capture variables do not exist until an operator captures",
		Enabled:     true,
		Name:        "capture_unset.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "unset capture",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/index.php",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{9200, 9203, 9204},
							NonTriggeredRules: []int{9201, 9202},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule &TX "@gt 0" "id:9202,phase:1,log"
SecRule &TX:1 "@eq 0" "id:9200,phase:1,log,setvar:'tx.no_capture=[%{tx.1}]'"
SecRule TX:1 "!@rx ." "id:9201,phase:1,log"
SecRule TX:no_capture "@streq []" "id:9203,phase:1,log"
SecRule &TX:10 "@eq 0" "id:9204,phase:1,log"
`,
})

// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "SecAction and SecMarker keep MATCHED_VAR of the last operator match",
		Enabled:     true,
		Name:        "matched_var_noop_rules.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "matched var survives no-operator rules",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test.php?Var=pre5payloadpost",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{7100, 7101, 7102, 7103},
							NonTriggeredRules: []int{7110, 7111},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule ARGS_GET:Var "@rx pre5payloadpost" "id:7100, phase:2, log, chain"
  SecAction "setvar:tx.var5=1,chain"
    SecRule MATCHED_VAR "@rx pre5"

SecRule ARGS_GET:Var "@rx pre5payloadpost" "id:7101, phase:2, log"
SecMarker AFTER_7101
SecAction "id:7102, phase:2, log, setvar:'tx.copy=%{MATCHED_VAR}'"
SecRule TX:copy "@rx pre5" "id:7103, phase:2, log"

SecRule ARGS_GET:Var "@rx nomatchhere" "id:7110, phase:2, log"
SecRule MATCHED_VAR_NAME "@rx UNKNOWN" "id:7111, phase:2, log"
`,
})

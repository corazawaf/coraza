// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "a chained TX is read in the phase the chain is defined for",
		Enabled:     true,
		Name:        "chains_tx_defined_phase.yaml",
	},
	Tests: []profile.Test{{
		Title: "exemption is withheld once the body has been scored",
		Stages: []profile.Stage{{Stage: profile.SubStage{
			Input: profile.StageInput{
				URI:     "/partner/note",
				Method:  "POST",
				Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
				Data:    "note=%3Cscript%3Ealert(1)%3C/script%3E",
			},
			Output: profile.ExpectedOutput{
				TriggeredRules:    []int{110, 130},
				NonTriggeredRules: []int{120},
				Interruption:      &profile.ExpectedInterruption{Status: 403, RuleID: 130, Action: "deny"},
			},
		}}},
	}},
	Rules: `
SecRuleEngine On
SecRequestBodyAccess On
SecAction "id:100,phase:1,pass,nolog,setvar:tx.risk=0"
SecRule ARGS "@detectXSS" "id:110,phase:2,pass,log,setvar:tx.risk=+5"
SecRule REQUEST_FILENAME "@beginsWith /partner/" "id:120,phase:2,pass,log,chain"
    SecRule TX:risk "@lt 5" "ctl:ruleRemoveById=130"
SecRule ARGS "@rx [<>]" "id:130,phase:2,deny,status:403,log"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "a chain is evaluated in the phase it is defined for, whatever other variables its chained rules list",
		Enabled:     true,
		Name:        "chains_tx_own_phase.yaml",
	},
	Tests: []profile.Test{{
		Title: "TX next to a variable of another phase",
		Stages: []profile.Stage{{Stage: profile.SubStage{
			Input: profile.StageInput{URI: "/own_phase"},
			Output: profile.ExpectedOutput{
				TriggeredRules: []int{10, 11, 12, 13, 14},
			},
		}}},
	}},
	Rules: `
SecRuleEngine On
SecRequestBodyAccess On
SecAction "id:1,phase:1,pass,nolog,setvar:tx.key=1"
SecRule REQUEST_URI "@beginsWith /own_phase" "id:10,phase:1,pass,log,chain"
    SecRule TX:key "@eq 1"
SecRule REQUEST_URI "@beginsWith /own_phase" "id:11,phase:1,pass,log,chain"
    SecRule TX:key|ARGS_POST:key "@eq 1"
SecRule REQUEST_URI "@beginsWith /own_phase" "id:12,phase:1,pass,log,chain"
    SecRule MATCHED_VAR|ARGS_POST:key "@beginsWith /own_phase"
SecRule REQUEST_URI "@beginsWith /own_phase" "id:13,phase:1,pass,log,chain"
    SecRule &ARGS_POST "@eq 0"
SecRule REQUEST_URI "@beginsWith /own_phase" "id:14,phase:3,pass,log,chain"
    SecRule TX:key|ARGS_POST:key "@eq 1"
`,
})

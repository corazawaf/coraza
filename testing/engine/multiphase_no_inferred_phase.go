// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"strings"

	"github.com/corazawaf/coraza/v3/testing/profile"
)

// Variables that change in several phases are read in the rule's own phase.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Description: "Variables without a single ready phase are read in the rule phase",
		Enabled:     true,
		Name:        "multiphase_no_inferred_phase.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "ARGS_COMBINED_SIZE counts the request body arguments",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/",
							Method:  "POST",
							Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
							Data:    "a=" + strings.Repeat("x", 1000),
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{100},
							Interruption: &profile.ExpectedInterruption{
								Status: 413,
								RuleID: 100,
								Action: "deny",
							},
						},
					},
				},
			},
		},
		{
			Title: "ENV sees a setenv of phase 2",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/",
							Method:  "POST",
							Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
							Data:    "b=1",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{201},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule ARGS_COMBINED_SIZE "@gt 256" "id:100,phase:2,deny,log,status:413"
SecRule ARGS_POST:b "@eq 1" "id:200,phase:2,pass,nolog,setenv:multiphase_b=1"
SecRule ENV:multiphase_b "@eq 1" "id:201,phase:2,pass,log"
`,
})

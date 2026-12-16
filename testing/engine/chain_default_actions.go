// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

// A chain member inherits the SecDefaultAction list of the phase of its chain starter,
// not the list of phase 2.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "A chain member inherits the SecDefaultAction of its chain's phase",
		Enabled:     true,
		Name:        "chain_default_actions.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "chain_default_actions",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/profile?title=%3Cscript%3E"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{910},
						},
					},
				},
				{
					// multiMatch of phase 1 reaches the second link of chain 911
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/profile?bio=%3Cscript%3E"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{911},
						},
					},
				},
				{
					// capture of phase 2 does not reach the middle link of a phase 1 chain
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/users/admin/?op=delete"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{912},
						},
					},
				},
				{
					// setvar of phase 1 runs once per link; the phase 2 setvar does not run
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/count"},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{913, 914},
							NonTriggeredRules: []int{915},
						},
					},
				},
			},
		},
	},
	Rules: `
SecDefaultAction "phase:1,log,auditlog,pass,multiMatch,setvar:'tx.p1=+1'"
SecDefaultAction "phase:2,log,auditlog,pass,capture,setvar:'tx.p2=+1'"

SecRule ARGS_GET:title "@contains <script" "id:910,phase:1,t:none,t:base64Decode"

SecRule REQUEST_FILENAME "@streq /profile" "id:911,phase:1,t:none,chain"
    SecRule ARGS_GET:bio "@contains <script" "t:none,t:base64Decode"

SecRule REQUEST_URI "@rx ^/users/(\w+)/" "id:912,phase:1,capture,t:none,chain"
    SecRule ARGS_GET:op "@rx ^(delete|drop)$" "t:none,chain"
    SecRule TX:1 "@streq admin" "t:none"

SecRule REQUEST_FILENAME "@streq /count" "id:913,phase:1,t:none,chain"
    SecRule REQUEST_METHOD "@streq GET" "t:none"

SecRule TX:p2 "@eq 1" "id:915,phase:2,t:none"
SecRule TX:p1 "@eq 2" "id:914,phase:2,t:none"
`,
})

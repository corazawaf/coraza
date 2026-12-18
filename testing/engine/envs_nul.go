// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// Under tinygo @inspectFile always matches, so 200103 cannot be asserted not to match.
//go:build !no_fs_access && !tinygo

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Test that setenv exports a value with a NUL byte instead of keeping the previous one",
		Enabled:     true,
		Name:        "envs_nul.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "setenv with NUL",
			Stages: []profile.Stage{
				{Stage: profile.SubStage{
					Input:  profile.StageInput{URI: "/?v=bad"},
					Output: profile.ExpectedOutput{TriggeredRules: []int{200101, 200102, 200103}},
				}},
				{Stage: profile.SubStage{
					Input:  profile.StageInput{URI: "/?v=1good"},
					Output: profile.ExpectedOutput{TriggeredRules: []int{200101, 200102}, NonTriggeredRules: []int{200103}},
				}},
				{Stage: profile.SubStage{
					Input:  profile.StageInput{URI: "/?v=bad%00"},
					Output: profile.ExpectedOutput{TriggeredRules: []int{200101, 200102, 200103}},
				}},
			},
		},
	},
	Rules: `
SecAction "id:200101, phase:1, setvar:tx.name=QENV, log"
SecRule ARGS:v "@rx ." "id:200102, phase:1, t:none, t:urlDecodeUni, setenv:QENV=%{MATCHED_VAR}, log"
SecRule TX:name "@inspectFile /usr/bin/printenv" "id:200103, phase:1, log"
`,
})

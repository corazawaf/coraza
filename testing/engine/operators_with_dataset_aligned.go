// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Description: "A dataset with extra blanks before the opening backtick holds only its listed records",
		Enabled:     true,
		Name:        "operators_with_dataset_aligned.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "listed value matches the aligned dataset",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Headers: map[string]string{"X-Token": "token1"},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{2031001},
						},
					},
				},
			},
		},
		{
			Title: "a lone backtick is not a record of the aligned dataset",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							Headers: map[string]string{"X-Token": "`"},
						},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{2031001},
						},
					},
				},
			},
		},
	},
	Rules: `
SecDataset aligned_dataset  ` + "`" + `
token1
token2
` + "`" + `
SecRule REQUEST_HEADERS:X-Token "@pmFromDataset aligned_dataset" "id:2031001,log,phase:1,pass"
`,
})

// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

// Integers beyond the range of an int are compared by their digits, not clamped to the same value.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Numeric operators compare integers beyond the int range",
		Enabled:     true,
		Name:        "numeric_operators_large.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "numeric_operators_large",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?n=20000000000000000000"},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{950, 951},
							NonTriggeredRules: []int{952, 953, 954},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?n=9500000000000000000"},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{953},
							NonTriggeredRules: []int{950, 951, 952, 954},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?n=10000000000000000000"},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{951, 953, 954},
							NonTriggeredRules: []int{950, 952},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?n=10000000000000000001"},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{950, 951},
							NonTriggeredRules: []int{952, 953, 954},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?n=-20000000000000000000"},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{952, 953},
							NonTriggeredRules: []int{950, 951, 954},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?n=-9500000000000000000"},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{953},
							NonTriggeredRules: []int{950, 951, 952, 954},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?n=5"},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{953},
							NonTriggeredRules: []int{950, 951, 952, 954},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?bid=20000000000000000000&ask=10000000000000000000"},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{955},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{URI: "/?bid=10000000000000000000&ask=20000000000000000000"},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{955},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule ARGS:n "@gt 10000000000000000000" "id:950,phase:2,log,pass"
SecRule ARGS:n "@ge 10000000000000000000" "id:951,phase:2,log,pass"
SecRule ARGS:n "@lt -10000000000000000000" "id:952,phase:2,log,pass"
SecRule ARGS:n "@le 10000000000000000000" "id:953,phase:2,log,pass"
SecRule ARGS:n "@eq 10000000000000000000" "id:954,phase:2,log,pass"
SecRule ARGS:bid "@gt %{ARGS.ask}" "id:955,phase:2,log,pass"
`,
})

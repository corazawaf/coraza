// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

// Phrases made only of, or edged by, Unicode white space must be kept as written:
// only ASCII white space is trimmed from list lines and dataset records.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Unicode white space in pmFromFile and SecDataset lists",
		Enabled:     true,
		Name:        "unicode_space_lists.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "phrase made of U+3000 is kept; shortened phrases do not match",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							// a = "x U+3000 y", b = "foo", c = "U+00A0 bar", d = "plain"
							URI: "/?a=x%E3%80%80y&b=foo&c=%C2%A0bar&d=plain",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{870, 872, 873, 874, 876},
							NonTriggeredRules: []int{871, 875},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule ARGS:a "@pmFromFile pmFromFile-unicode.dat" "id:870,phase:2,log,pass"
SecRule ARGS:b "@pmFromFile pmFromFile-unicode.dat" "id:871,phase:2,log,pass"
SecRule ARGS:c "@pmFromFile pmFromFile-unicode.dat" "id:872,phase:2,log,pass"
SecRule ARGS:d "@pmFromFile pmFromFile-unicode.dat" "id:873,phase:2,log,pass"
SecDataset uni_dataset ` + "`" + `
` + "　" + `
foo` + "　" + `
` + " " + `bar
  plain 
` + "`" + `
SecRule ARGS:a "@pmFromDataset uni_dataset" "id:874,phase:2,log,pass"
SecRule ARGS:b "@pmFromDataset uni_dataset" "id:875,phase:2,log,pass"
SecRule ARGS:c "@pmFromDataset uni_dataset" "id:876,phase:2,log,pass"
`,
})

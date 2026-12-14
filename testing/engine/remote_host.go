// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Description: "Test that REMOTE_HOST holds the client address",
		Enabled:     true,
		Name:        "remote_host.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "remote host matches client address",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{1},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REMOTE_HOST "@ipMatch 127.0.0.0/8" "id:1,log,phase:1,pass"
`,
})

// Copyright 2025 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// A chain starter without an id is refused by coraza.rule.mandatory_rule_id_check.
//go:build !coraza.rule.mandatory_rule_id_check

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

// The chained rules of a starter without an id keep the starter's RULE:severity.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "contributor",
		Description: "Test RULE:severity in the chain of a starter without an id",
		Enabled:     true,
		Name:        "rulemetadata_rule_severity_idless_chain.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "rule_severity_idless_chain",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{7},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REQUEST_METHOD "@unconditionalMatch" "pass, severity:2, chain"
  SecRule RULE:severity "@streq 2" "setvar:tx.idless_chain_severity=%{rule.severity}"
SecRule TX:idless_chain_severity "@streq 2" "id:7, log"
`,
})

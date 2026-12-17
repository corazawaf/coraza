// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "jptosso",
		Description: "Test if the rule metadata",
		Enabled:     true,
		Name:        "rulemetadata.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "rulemetadata",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{1, 2},
						},
					},
				},
			},
		},
	},
	Rules: `
SecAction "id:1, log, severity:5"
SecRule HIGHEST_SEVERITY "@eq 5" "id:2, log"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "majiayu000",
		Description: "Test HIGHEST_SEVERITY defaults to 255 when no rules with severity fire",
		Enabled:     true,
		Name:        "rulemetadata_default_severity.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "highest_severity_default",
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
SecRule HIGHEST_SEVERITY "@eq 255" "id:1, log"
`,
})

// Regression: a rule without severity must not poison HIGHEST_SEVERITY.
// Without the RuleSeverityUnset sentinel (-1), the no-severity rule's zero value (0)
// would win over a later explicit severity:5, leaving HIGHEST_SEVERITY stuck at 0.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "majiayu000",
		Description: "Test that rules without severity do not poison HIGHEST_SEVERITY",
		Enabled:     true,
		Name:        "rulemetadata_no_severity_poison.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "no_severity_then_explicit",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{1, 2, 3},
						},
					},
				},
			},
		},
	},
	Rules: `
SecAction "id:1, log"
SecAction "id:2, log, severity:5"
SecRule HIGHEST_SEVERITY "@eq 5" "id:3, log"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "majiayu000",
		Description: "Test HIGHEST_SEVERITY with multiple severities keeps the lowest number",
		Enabled:     true,
		Name:        "rulemetadata_highest_severity.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "highest_severity_multiple",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{1, 2, 3},
						},
					},
				},
			},
		},
	},
	Rules: `
SecAction "id:1, log, severity:5"
SecAction "id:2, log, severity:2"
SecRule HIGHEST_SEVERITY "@eq 2" "id:3, log"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "majiayu000",
		Description: "Test chained rule starter severity prevails over subrule severity",
		Enabled:     true,
		Name:        "rulemetadata_chain_starter_severity.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "chain_starter_severity_only",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/chain-starter",
							Headers: map[string]string{
								"Host": "chain.example",
							},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{1, 2},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REQUEST_URI "@streq /chain-starter" "id:1, phase:1, log, severity:5, chain"
  SecRule REQUEST_HEADERS:Host "@streq chain.example" "severity:1"
SecRule HIGHEST_SEVERITY "@eq 5" "id:2, phase:1, log"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "majiayu000",
		Description: "Test chained subrule severity has no effect without starter severity",
		Enabled:     true,
		Name:        "rulemetadata_chain_no_starter_severity.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "chain_subrule_severity_ignored_without_starter",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/chain-no-starter",
							Headers: map[string]string{
								"Host": "chain.example",
							},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{1, 2},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REQUEST_URI "@streq /chain-no-starter" "id:1, phase:1, log, chain"
  SecRule REQUEST_HEADERS:Host "@streq chain.example" "severity:1"
SecRule HIGHEST_SEVERITY "@eq 255" "id:2, phase:1, log"
`,
})

// RULE:severity holds the number, is absent without a severity action, and a chain keeps the starter's value.
// The chain of a starter without an id lives in rulemetadata_idless.go.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "contributor",
		Description: "Test RULE:severity is numeric and unset when no severity action",
		Enabled:     true,
		Name:        "rulemetadata_rule_severity.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "rule_severity_numeric",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{1, 2, 3, 4, 5, 6},
						},
					},
				},
			},
		},
	},
	Rules: `
SecAction "id:1, log, severity:CRITICAL, setvar:tx.hits_severity_%{rule.severity}=+1"
SecRule TX:hits_severity_2 "@eq 1" "id:2, log"
SecRule RULE:severity "@streq 4" "id:3, log, severity:WARNING"
SecRule REQUEST_METHOD "@unconditionalMatch" "id:4, log, severity:3, chain"
  SecRule RULE:severity "@streq 3" "chain"
    SecRule RULE:severity "@streq 3" "setvar:tx.chain_severity=%{rule.severity}"
SecRule TX:chain_severity "@streq 3" "id:5, log"
SecRule &RULE:severity "@eq 0" "id:6, log"
`,
})

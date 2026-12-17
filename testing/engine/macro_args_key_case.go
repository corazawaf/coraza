// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var offsiteRedirectDenied = profile.ExpectedOutput{
	TriggeredRules: []int{1001, 1002, 1004},
	Interruption:   &profile.ExpectedInterruption{RuleID: 1002, Action: "deny", Status: 403},
}

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "a macro reads an ARGS key in the case the rule writes it",
		Enabled:     true,
		Name:        "macro_args_key_case",
	},
	Tests: []profile.Test{
		{
			Title: "ReturnUrl",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input:  profile.StageInput{URI: "/login?ReturnUrl=//evil.example/"},
				Output: offsiteRedirectDenied,
			}}},
		},
		{
			Title: "ReturnUrl_and_returnurl",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input:  profile.StageInput{URI: "/login?ReturnUrl=//evil.example/&returnurl=/home"},
				Output: offsiteRedirectDenied,
			}}},
		},
	},
	Rules: `
SecRuleEngine On
SecRule &ARGS_GET:ReturnUrl "@ge 1" "id:1001,phase:1,pass,log,setvar:tx.return_url=%{ARGS_GET.ReturnUrl}"
SecAction "id:1003,phase:1,pass,nolog,setvar:tx.args_return_url=%{ARGS.ReturnUrl}"
SecRule TX:args_return_url "@rx ^(?:https?:)?//" "id:1004,phase:1,pass,log"
SecRule TX:return_url "@rx ^(?:https?:)?//" "id:1002,phase:1,deny,status:403,log,msg:'Off-site redirect target'"
`,
})

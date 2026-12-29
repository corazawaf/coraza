// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

func slashStage(uri string, headers map[string]string, hit int) profile.Stage {
	out := profile.ExpectedOutput{}
	if hit == 0 {
		out.NonTriggeredRules = []int{825, 826, 827, 828}
	} else {
		out.TriggeredRules = []int{hit}
		out.Interruption = &profile.ExpectedInterruption{RuleID: hit, Action: "deny", Status: 403}
	}
	return profile.Stage{Stage: profile.SubStage{
		Input:  profile.StageInput{URI: uri, Method: "GET", Headers: headers},
		Output: out,
	}}
}

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "a slash inside a plain variable key is a literal character",
		Enabled:     true,
		Name:        "variable_key_slash.yaml",
	},
	Tests: []profile.Test{
		{Title: "key with a slash selects that argument", Stages: []profile.Stage{slashStage("/?redirect/url=attackA", nil, 825)}},
		{Title: "key with a slash does not select a look-alike name", Stages: []profile.Stage{slashStage("/?xredirecturx=attackA", nil, 0)}},
		{Title: "exclusion with a slash keeps other arguments inspected", Stages: []profile.Stage{slashStage("/?query=attackB", nil, 826)}},
		{Title: "exclusion with a slash removes that argument", Stages: []profile.Stage{slashStage("/?q/x=attackB", nil, 0)}},
		{Title: "target after a slash key is kept", Stages: []profile.Stage{slashStage("/?x=1", map[string]string{"Cookie": "sid=attackC"}, 827)}},
		{Title: "key that starts with a slash and has no closing slash selects that argument", Stages: []profile.Stage{slashStage("/?%2Fabc=attackD", nil, 828)}},
		{Title: "key that starts with a slash and has no closing slash is not a regex", Stages: []profile.Stage{slashStage("/?ab=attackD", nil, 0)}},
	},
	Rules: `
SecRule ARGS:redirect/url "@contains attackA" "id:825,phase:2,log,deny,status:403"
SecRule ARGS|!ARGS:q/x "@contains attackB" "id:826,phase:2,log,deny,status:403"
SecRule ARGS_NAMES|ARGS:a/b|REQUEST_COOKIES "@contains attackC" "id:827,phase:2,log,deny,status:403"
SecRule ARGS:/abc "@contains attackD" "id:828,phase:2,log,deny,status:403"
`,
})

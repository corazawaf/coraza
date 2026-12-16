// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// XML currently disabled on TinyGo
//go:build !tinygo

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "The XML body processor rejects bodies that are not an XML document",
		Enabled:     true,
		Name:        "xmlnotdocument.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "text between processing instruction markers",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{
						URI:     "/",
						Method:  "POST",
						Headers: map[string]string{"content-type": "text/xml"},
						Data:    `{"a": "<?x ", "file": "../../etc/passwd", "z": "?>"}`,
					},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{9101},
					},
				},
			}},
		},
		{
			Title: "text only, no root element",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{
						URI:     "/",
						Method:  "POST",
						Headers: map[string]string{"content-type": "text/xml"},
						Data:    `{"file": "../../etc/passwd"}&#`,
					},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{9101},
					},
				},
			}},
		},
		{
			Title: "text after the root element",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{
						URI:     "/",
						Method:  "POST",
						Headers: map[string]string{"content-type": "text/xml"},
						Data:    `<a>x</a>../../etc/passwd`,
					},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{9101, 9102},
					},
				},
			}},
		},
		{
			Title: "document with byte order mark, prolog and comments",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{
						URI:     "/",
						Method:  "POST",
						Headers: map[string]string{"content-type": "text/xml"},
						Data:    "\ufeff<?xml version=\"1.0\"?>\n<!-- c --><a>fine</a>\n<!-- d -->\n",
					},
					Output: profile.ExpectedOutput{
						NonTriggeredRules: []int{9101},
					},
				},
			}},
		},
		{
			Title: "undeclared entity reference",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{
						URI:     "/",
						Method:  "POST",
						Headers: map[string]string{"content-type": "text/xml"},
						Data:    `<a>&foo;</a>`,
					},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{9101},
					},
				},
			}},
		},
		{
			Title: "HTML entity name in an attribute value",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{
						URI:     "/",
						Method:  "POST",
						Headers: map[string]string{"content-type": "text/xml"},
						Data:    `<a b="&nbsp;">x</a>`,
					},
					Output: profile.ExpectedOutput{
						TriggeredRules: []int{9101},
					},
				},
			}},
		},
		{
			Title: "predefined and character references, ampersand in a comment and CDATA",
			Stages: []profile.Stage{{
				Stage: profile.SubStage{
					Input: profile.StageInput{
						URI:     "/",
						Method:  "POST",
						Headers: map[string]string{"content-type": "text/xml"},
						Data:    `<a b="&quot;">&lt;&#60;&#x3C;<!-- & --><![CDATA[&]]></a>`,
					},
					Output: profile.ExpectedOutput{
						NonTriggeredRules: []int{9101},
					},
				},
			}},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:content-type "text/xml" "id:9100,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQBODY_ERROR "!@eq 0" "id:9101,phase:2,log,block"
SecRule XML:/* "@contains ../" "id:9102,phase:2,log,block"
`,
})

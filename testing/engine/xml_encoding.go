// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// XML currently disabled on TinyGo
//go:build !tinygo

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

func xmlEncodingStage(data string, triggered, notTriggered []int) profile.Stage {
	return profile.Stage{
		Stage: profile.SubStage{
			Input: profile.StageInput{
				URI:     "/index.php",
				Method:  "POST",
				Headers: map[string]string{"content-type": "application/xml"},
				Data:    data,
			},
			Output: profile.ExpectedOutput{
				TriggeredRules:    triggered,
				NonTriggeredRules: notTriggered,
			},
		},
	}
}

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Test that a declared non-UTF-8 XML encoding is a body error whatever the spacing",
		Enabled:     true,
		Name:        "xmlencoding.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "declared encoding",
			Stages: []profile.Stage{
				xmlEncodingStage(`<?xml version="1.0" encoding="UTF-8"?><a>x</a>`, nil, []int{239101}),
				xmlEncodingStage(`<?xml version="1.0" encoding="UTF-7"?><a>x</a>`, []int{239101}, nil),
				xmlEncodingStage(`<?xml version="1.0" encoding = "UTF-7"?><a>x</a>`, []int{239101}, nil),
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:content-type "application/xml" "id:239100,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQBODY_ERROR "!@eq 0" "id:239101,phase:2,log,block"
`,
})

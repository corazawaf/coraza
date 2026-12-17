// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

// XML currently disabled on TinyGo
//go:build !tinygo

package engine

import (
	"strings"

	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "jptosso",
		Description: "Test if the body processors work",
		Enabled:     true,
		Name:        "postxml.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "postxml",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/index.php?t1=aaa&t2=bbb&t3=ccc",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/xml",
							},
							Data: `<?xml version="1.0"?><xml><Cs7QAF attribute_name="attribute_value">test123</Cs7QAF></xml>`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{101, 102, 500},
							NonTriggeredRules: []int{103},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:content-type "application/xml" "id: 100, phase:1, pass, log, ctl:requestBodyProcessor=XML"
SecRule REQBODY_PROCESSOR "XML" "id: 101,phase:2,log,block"
SecRule XML:/*|XML://@* "test123" "id:102, phase:2,log,block"
#REQUEST_BODY must be empty for XML body processor
SecRule XML:/* "test123" "id:500, log"
SecRule XML://@* "attribute_value" "id:501, log"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "XML nesting deeper than the recursion limit is a body error",
		Enabled:     true,
		Name:        "postxmldepth.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "postxmldepth",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/xml",
							},
							Data: strings.Repeat("<a>", 1025) + strings.Repeat("</a>", 1025),
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{200002},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/xml",
							},
							Data: strings.Repeat("<a>", 1024) + strings.Repeat("</a>", 1024),
						},
						Output: profile.ExpectedOutput{
							NonTriggeredRules: []int{200002},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:content-type "application/xml" "id:100, phase:1, pass, ctl:requestBodyProcessor=XML"
SecRule REQBODY_ERROR "!@eq 0" "id:200002, phase:2, log, pass"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "XML values past SecArgumentsLimit are dropped and the request is flagged",
		Enabled:     true,
		Name:        "postxmllimit.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "postxmllimit",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/xml",
							},
							Data: `<r><a>kept1</a><a>kept2</a><a>kept3</a><a>dropped4</a></r>`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{101, 200002, 200005},
							NonTriggeredRules: []int{102},
							LogContains:       "XML: SecArgumentsLimit exceeded",
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/xml",
							},
							Data: `<r><a>kept1</a><a>kept2</a><a>kept3</a></r>`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{101},
							NonTriggeredRules: []int{102, 200002, 200005},
						},
					},
				},
				{
					// One tag holds every value: the limit applies inside it too.
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/xml",
							},
							Data: `<r a="kept1" b="kept2" c="kept3" d="dropped4" e="dropped5"/>`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{101, 200002, 200005},
							NonTriggeredRules: []int{102},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecArgumentsLimit 3
SecRule REQUEST_HEADERS:content-type "application/xml" "id:100, phase:1, pass, ctl:requestBodyProcessor=XML"
SecRule XML:/*|XML://@* "@streq kept3" "id:101, phase:2, log, pass"
SecRule XML:/*|XML://@* "@beginsWith dropped" "id:102, phase:2, log, pass"
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:200005, phase:2, log, pass"
SecRule REQBODY_ERROR "!@eq 0" "id:200002, phase:2, log, pass, logdata:'%{reqbody_error_msg}'"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Test if the response XML body processor works",
		Enabled:     true,
		Name:        "response_xml.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "response_xml",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/index.php",
							Method: "GET",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{200, 201, 600, 601},
							NonTriggeredRules: []int{203},
							Headers: map[string]string{
								"content-type": "application/xml",
							},
							Data: `<?xml version="1.0"?><xml><Cs7QAF attribute_name="attribute_value">test123</Cs7QAF></xml>`,
						},
					},
				},
			},
		},
	},
	Rules: `
SecResponseBodyAccess On
SecResponseBodyMimeType application/xml
SecRule RESPONSE_HEADERS:content-type "application/xml" "id: 200, phase:3, pass, log, ctl:responseBodyProcessor=XML"
SecRule RES_BODY_PROCESSOR "XML" "id: 201, phase:4, log, pass"
SecRule RESPONSE_XML:/* "test123" "id:600, phase:4, log, pass"
SecRule RESPONSE_XML://@* "attribute_value" "id:601, phase:4, log, pass"
SecRule RESPONSE_XML:/* "should_not_match" "id:203, phase:4, log, pass"
`,
})

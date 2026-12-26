// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"strings"

	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "jptosso",
		Description: "Test if the JSON request/response body work",
		Enabled:     true,
		Name:        "jsonyaml",
	},
	Tests: []profile.Test{
		{
			Title: "json",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/index.php?json.test=456",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/json",
							},
							Data: `{"test":123, "test2": 456, "test3": [22, 44, 55]}`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								100,
								101,
								1100,
								1101,
								1102,
								1010,
								1000,
								1011,
							},
							NonTriggeredRules: []int{
								1111,
								103,
							},
							Headers: map[string]string{
								"Content-Type": "application/json",
							},
							Data: `{"test": 123, "test2": 456, "test3": [22, 44, 55], "test4": 3}`,
						},
					},
				},
			},
		},
		{
			Title: "invalid json response sets RES_BODY_ERROR",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/index.php",
							Method: "GET",
						},
						Output: profile.ExpectedOutput{
							Headers: map[string]string{
								"Content-Type": "application/json",
							},
							Data: `{"test": 123`,
							TriggeredRules: []int{
								1000,
								1112,
							},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType application/json
SecRule REQUEST_HEADERS:content-type "application/json" "id: 100, phase:1, pass, log, ctl:requestBodyProcessor=JSON"
SecRule RESPONSE_HEADERS:content-type "application/json" "id:1000, phase:3, pass, log, ctl:responseBodyProcessor=JSON"
SecRule REQBODY_PROCESSOR "JSON" "id: 101,phase:2,log,block"

SecRule REQBODY_ERROR "!@eq 0" "id:1111, phase:2, log, block"

SecRule REQUEST_BODY "456" "id:103, phase:2, log"
SecRule ARGS:json.test "@eq 123" "id:1100, phase:2, log, block"
SecRule ARGS:json.test3.2 "@eq 55" "id:1101, phase:2, log, block"

# Both GET and POST can be matched for the same key
SecRule ARGS:json.test "@eq 456" "id:1102, phase:2, log, block"

SecRule ARGS:json.test3 "@eq 3" "id: 1010, phase:2, log, block"
SecRule RESPONSE_ARGS:json.test4 "@eq 3" "id: 1011, phase:4, log, block"
SecRule RES_BODY_ERROR "!@eq 0" "id:1112, phase:4, log, block"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "kabbohus",
		Description: "Test if truncated JSON request/response body work",
		Enabled:     true,
		Name:        "truncatedjsonyaml",
	},
	Tests: []profile.Test{
		{
			Title: "json",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/index.php?json.test=456",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/json",
							},
							Data: `{"test":123, "test2": 456, "test3": [22, 44, 55]}`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								100,
								101,
								1100,
								1101,
								1104,
								1010,
								1000,
								1011,
								1110,
								1200,
								1201,
							},
							NonTriggeredRules: []int{
								103,
								1102,
								1103,
								1111,
								1202,
								1203,
							},
							Headers: map[string]string{
								"Content-Type": "application/json",
							},
							Data: `{"test": 123, "test2": 456, "test3": [22, 44, 55], "test4": 3}`,
						},
					},
				},
			},
		},
		{
			Title: "json cut by the client below the limit is rejected",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI: "/index.php", Method: "POST",
					Headers: map[string]string{"content-type": "application/json"},
					Data:    `{"test":123`,
				},
				Output: profile.ExpectedOutput{
					TriggeredRules:    []int{100, 101, 1100, 1111, 1200},
					NonTriggeredRules: []int{1110},
					Interruption:      &profile.ExpectedInterruption{Status: 400, RuleID: 1111, Action: "deny"},
				},
			}}},
		},
		{
			Title: "malformed json reaching the limit is still rejected",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI: "/index.php", Method: "POST",
					Headers: map[string]string{"content-type": "application/json"},
					Data:    `{"test":123, bad:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`,
				},
				Output: profile.ExpectedOutput{
					TriggeredRules: []int{100, 101, 1100, 1110, 1111, 1200},
					Interruption:   &profile.ExpectedInterruption{Status: 400, RuleID: 1111, Action: "deny"},
				},
			}}},
		},
		{
			Title: "json response cut mid-string by the limit is inspected without RES_BODY_ERROR",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/index.php", Method: "GET"},
				Output: profile.ExpectedOutput{
					Headers:           map[string]string{"Content-Type": "application/json"},
					Data:              `{"test4": 3, "long": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`,
					TriggeredRules:    []int{1000, 1011, 1112},
					NonTriggeredRules: []int{1113},
				},
			}}},
		},
		{
			Title: "malformed json response reaching the limit still sets RES_BODY_ERROR",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/index.php", Method: "GET"},
				Output: profile.ExpectedOutput{
					Headers:        map[string]string{"Content-Type": "application/json"},
					Data:           `{"test4": 3} trailing garbage padding past the seventy byte response body limit`,
					TriggeredRules: []int{1000, 1011, 1112, 1113},
				},
			}}},
		},
	},
	Rules: `
SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType application/json
SecRequestBodyLimitAction ProcessPartial
SecRequestBodyLimit 40
SecResponseBodyLimitAction ProcessPartial
SecResponseBodyLimit 70
SecRule REQUEST_HEADERS:content-type "application/json" "id: 100, phase:1, pass, log, ctl:requestBodyProcessor=JSON"
SecRule RESPONSE_HEADERS:content-type "application/json" "id:1000, phase:3, pass, log, ctl:responseBodyProcessor=JSON"
SecRule REQBODY_PROCESSOR "JSON" "id: 101,phase:2,log,block"

SecRule INBOUND_DATA_ERROR "@eq 1" "id:1110, phase:2, log, pass"

SecRule REQUEST_BODY "456" "id:103, phase:2, log"
SecRule ARGS:json.test "@eq 123" "id:1100, phase:2, log, block"
SecRule ARGS:json.test3.0 "@eq 22" "id:1101, phase:2, log, block"
SecRule ARGS:json.test3.1 "@eq 44" "id:1102, phase:2, log, block"
SecRule ARGS:json.test3.2 "@eq 55" "id:1103, phase:2, log, block"

# Both GET and POST can be matched for the same key
SecRule ARGS:json.test "@eq 456" "id:1104, phase:2, log, block"

SecRule ARGS:json.test3 "@eq 1" "id: 1010, phase:2, log, block"

# Check ARGS_POST
SecRule ARGS_POST:json.test "@eq 123" "id:1200, phase:2, log, block"
SecRule ARGS_POST:json.test3.0 "@eq 22" "id:1201, phase:2, log, block"
SecRule ARGS_POST:json.test3.1 "@eq 44" "id:1202, phase:2, log, block"
SecRule ARGS_POST:json.test3.2 "@eq 55" "id:1203, phase:2, log, block"

SecRule REQBODY_ERROR "!@eq 0" "id:1111, phase:2, log, deny, status:400"

SecRule RESPONSE_ARGS:json.test4 "@eq 3" "id: 1011, phase:4, log, block"
SecRule OUTBOUND_DATA_ERROR "@eq 1" "id:1112, phase:4, log, pass"
SecRule RES_BODY_ERROR "!@eq 0" "id:1113, phase:4, log, pass"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "M4tteoP",
		Description: "A JSON body whose flattened form outgrows its byte budget is a request body error, not an argument limit",
		Enabled:     true,
		Name:        "json_flatten_budget.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "flattened form over budget",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/json",
							},
							// ~4 MB flattened from about 200 arguments, against a 160 KB budget.
							Data: `{"first":"kept","` + strings.Repeat("a", 20000) + `":` +
								strings.Repeat("[", 200) + "1" + strings.Repeat("]", 200) + `}`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{100, 200002, 1100},
							NonTriggeredRules: []int{200005},
							LogContains:       "JSON: flattened form exceeds the 163368 byte budget for a 20421 byte body",
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:content-type "application/json" "id:100, phase:1, pass, log, ctl:requestBodyProcessor=JSON"

SecRule REQBODY_ERROR "!@eq 0" "id:200002, phase:2, log, pass, logdata:'%{reqbody_error_msg}'"
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:200005, phase:2, log, pass"

# What was flattened before the budget ran out is still inspected
SecRule ARGS_POST:json.first "@streq kept" "id:1100, phase:2, log, pass"
`,
})

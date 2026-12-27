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
								1111,
								1200,
								1201,
							},
							NonTriggeredRules: []int{
								103,
								1102,
								1103,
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
	},
	Rules: `
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType application/json
SecRequestBodyLimitAction ProcessPartial
SecRequestBodyLimit 40
SecRule REQUEST_HEADERS:content-type "application/json" "id: 100, phase:1, pass, log, ctl:requestBodyProcessor=JSON"
SecRule RESPONSE_HEADERS:content-type "application/json" "id:1000, phase:3, pass, log, ctl:responseBodyProcessor=JSON"
SecRule REQBODY_PROCESSOR "JSON" "id: 101,phase:2,log,block"

SecRule REQBODY_ERROR "!@eq 0" "id:1111, phase:2, log, block"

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

SecRule RESPONSE_ARGS:json.test4 "@eq 3" "id: 1011, phase:4, log, block"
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

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "GeunYeongii",
		Description: "SecJsonArgumentsLimit bounds JSON bodies apart from SecArgumentsLimit",
		Enabled:     true,
		Name:        "json_arguments_limit.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "JSON request body above SecArgumentsLimit but within SecJsonArgumentsLimit",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/json",
							},
							// 8 leaves in nested objects and arrays, plus 3 array-length entries
							Data: `{"rooms":{"a":{"ops":[{"op":"x"}]},"b":{"ops":[{"op":"y"}]}},"lists":[0,1,2,3,4,5]}`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{100, 1100},
							NonTriggeredRules: []int{200004, 200005},
						},
					},
				},
			},
		},
		{
			Title: "JSON request body above SecJsonArgumentsLimit",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/json",
							},
							Data: `{"lists":[0,1,2,3,4,5,6,7,8,9,10,11]}`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{100, 200005},
						},
					},
				},
			},
		},
		{
			Title: "JSON response body above SecArgumentsLimit but within SecJsonArgumentsLimit",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "GET",
						},
						Output: profile.ExpectedOutput{
							Headers: map[string]string{
								"content-type": "application/json",
							},
							Data:              `{"a":1,"b":2,"c":3,"d":4,"e":5}`,
							TriggeredRules:    []int{1000, 1101},
							NonTriggeredRules: []int{200004, 200005, 200006},
						},
					},
				},
			},
		},
		{
			Title: "JSON response body above SecJsonArgumentsLimit",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "GET",
						},
						Output: profile.ExpectedOutput{
							Headers: map[string]string{
								"content-type": "application/json",
							},
							Data:           `{"lists":[0,1,2,3,4,5,6,7,8,9,10]}`,
							TriggeredRules: []int{1000, 200006, 1102},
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
SecArgumentsLimit 3
SecJsonArgumentsLimit 10
SecRule REQUEST_HEADERS:content-type "application/json" "id:100, phase:1, pass, log, ctl:requestBodyProcessor=JSON"
SecRule RESPONSE_HEADERS:content-type "application/json" "id:1000, phase:3, pass, log, ctl:responseBodyProcessor=JSON"

SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:200004, phase:1, log, pass"
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:200005, phase:2, log, pass"
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:200006, phase:4, log, pass"

# The last leaf of the nested body is still inspected
SecRule ARGS_POST:json.lists.5 "@eq 5" "id:1100, phase:2, log, pass"
# The values kept from a response body are inspected too
SecRule RESPONSE_ARGS:json.e "@eq 5" "id:1101, phase:4, log, pass"
SecRule RESPONSE_ARGS:json.lists.9 "@eq 9" "id:1102, phase:4, log, pass"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "GeunYeongii",
		Description: "Without SecJsonArgumentsLimit, JSON bodies keep following SecArgumentsLimit",
		Enabled:     true,
		Name:        "json_arguments_limit_default.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "JSON request body above SecArgumentsLimit",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/json",
							},
							Data: `{"a":1,"b":2,"c":3,"d":4}`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{100, 200005},
							NonTriggeredRules: []int{1100},
						},
					},
				},
			},
		},
		{
			Title: "JSON response body above SecArgumentsLimit",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/",
							Method: "GET",
						},
						Output: profile.ExpectedOutput{
							Headers: map[string]string{
								"content-type": "application/json",
							},
							Data:           `{"a":1,"b":2,"c":3,"d":4}`,
							TriggeredRules: []int{1000, 200006},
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
SecArgumentsLimit 3
SecRule REQUEST_HEADERS:content-type "application/json" "id:100, phase:1, pass, log, ctl:requestBodyProcessor=JSON"
SecRule RESPONSE_HEADERS:content-type "application/json" "id:1000, phase:3, pass, log, ctl:responseBodyProcessor=JSON"
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:200005, phase:2, log, pass"
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:200006, phase:4, log, pass"

# Only the first SecArgumentsLimit values are kept
SecRule ARGS_POST:json.d "@eq 4" "id:1100, phase:2, log, pass"
`,
})

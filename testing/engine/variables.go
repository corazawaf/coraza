// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"github.com/corazawaf/coraza/v3/testing/profile"
)

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "jptosso",
		Description: "Test if the variables work",
		Enabled:     true,
		Name:        "variables.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "variables",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/index.php?t1=aaa&t2=bbb&t3=ccc&a=test&jsessionid=74B0CB414BD77D17B5680A6386EF1666",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/x-www-form-urlencoded",
								"CookIe":       "phpmyadminphp=test",
								"user-agent":   "<ModSecurity CRS 3 Tests",
							},
							Data: `pineapple=123&file=cat+/etc/\passw\d`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								1,
								1234,
								// 2,
								15,
								110,
								130,
								200,
								300,
								400,
								10,
								500,
								600,
								700,
								100,
								1000,
								// 1500,
								123123,
								9123,
								99999,
							},
							NonTriggeredRules: []int{
								800,
								900,
								1100,
								920274,
								9124,
							},
							LogContains: `id "1234"`,
						},
					},
				},
			},
		},
		{
			Title: "a key without a closing slash is a literal key",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/index.php?abc=regex&%2Fabc=literal&zzz=piped&q=slash&%2F=excluded&ab=trailing&a%2Fb=inner",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								1301,
								1303,
								1305,
								1307,
								1309,
							},
							NonTriggeredRules: []int{
								1302,
								1304,
								1306,
								1308,
							},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REQBODY_PROCESSOR "" "id: 10, log"
SecRequestBodyAccess On
SecRule ARGS:/^t1$/ "aaa" "id:1,phase:1,block,log"
SecRule &ARGS_GET:/t.*/ "@gt 2" "id: 1234, phase:1, block, log, setenv:test=some-secret"
# TODO
#SecRule &ARGS_GET|!ARGS_GET:/.*/ "@eq 0" "id: 1500, phase:1, block, log"
SecRule REQUEST_METHOD "POST" "id:15, log"
SecAction "id:100,log,setvar:'tx.test=%{REQUEST_METHOD}'"
SecRule TX:test "POST" "id:110,log"

SecAction "id:130,setvar:'tx.allowed_methods=GET HEAD OPTIONS'"
SecRule REQUEST_METHOD "!@within %{tx.allowed_methods}" "id:200,log"

SecRule REQUEST_COOKIES:pHpMyAdmInPhp "test" "id:300,phase:1,block,log"
SecRule ARGS_GET_NAMES "t1" "id:400,log"

SecRule ARGS_NAMES "jsessionid" "id: 500, log, phase:2"
SecRule ARGS_NAMES "pineapple" "id: 600, log, phase:2"
SecRule ARGS "(?:^|[^\x5c])\x5c[cdeghijklmpqwxyz123456789]" "id:700,log,phase:2"

SecRule ARGS|!ARGS:t1 "aaa" "id:800,log,phase:1"

SecRule ARGS|!ARGS:/t.*/ "aaa" "id:900,log,phase:1"
SecRule ARGS|!ARGS:/js.*/ "bbb" "id:1000,log,phase:1"
SecRule ARGS|!ARGS:/js.*/ "74B0CB414BD77D17B5680A6386EF1666" "id:1100,log,phase:1"

SecRule REQUEST_HEADERS|!REQUEST_HEADERS:User-Agent|!REQUEST_HEADERS:Referer|!REQUEST_HEADERS:Cookie|!REQUEST_HEADERS:Sec-Fetch-User|!REQUEST_HEADERS:Sec-CH-UA-Mobile \
  "@validateByteRange 32,34,38,42-59,61,65-90,95,97-122" "id:920274,phase:1,log,t:none,t:urlDecodeUni"

SecRule REQUEST_METHOD "^.*$" "capture,id:123123,phase:1,t:length,log,setvar:'tx.testuru=%{tx.0}',chain"
  SecRule TX:testuru "@eq 4" ""

SecRule ARGS:t1 "bbb" "id:9123,phase:1,log"
SecRuleUpdateTargetById 9123 "ARGS:t2"

SecRule ARGS "bbb" "id:9124,phase:1,log"
SecRuleUpdateTargetById 9124 "!ARGS:t2"

SecAction "id: 99999, log, msg:'%{env.test}'"

SecRule ARGS:/abc "@streq literal" "id:1301,phase:1,log"
SecRule ARGS:/abc "@streq regex" "id:1302,phase:1,log"
SecRule ARGS:/abc|ARGS:zzz "@streq piped" "id:1303,phase:1,log"
SecRule ARGS|!ARGS:/ "@streq excluded" "id:1304,phase:1,log"
SecRule ARGS|!ARGS:/ "@streq slash" "id:1305,phase:1,log"
SecRule ARGS:ab/ "@streq trailing" "id:1306,phase:1,log"
SecRule ARGS:a/b "@streq inner" "id:1307,phase:1,log"
SecRule ARGS:a/b "@streq regex" "id:1308,phase:1,log"
SecRule &ARGS:/abc "@eq 1" "id:1309,phase:1,log"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "M4tteoP",
		Description: "Test variables with []",
		Enabled:     true,
		Name:        "variables_with_square_brackets.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "variables_with_square_brackets",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/index.php",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/x-www-form-urlencoded",
							},
							Data: `key[value]=sensitive&key2[]=newValue`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								10,
								11,
							},
							NonTriggeredRules: []int{
								9,
							},
							LogContains: `Message from rule 10: ARGS_POST:key[value] sensitive`,
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/index.php",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/x-www-form-urlencoded",
							},
							Data: `key2[name]=PaYlOaD`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								12,
							},
							NonTriggeredRules: []int{
								9,
								10,
								11,
							},
							LogContains: `Message from rule 12: ARGS_POST:key2[name], macro expansion: PaYlOaD`,
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule ARGS:key "@contains sensitive" "id:9,phase:2,pass"
SecRule ARGS_POST:key[value] "@contains sensitive" "id:10,phase:2,pass,log,logdata:'Message from rule 10: %{MATCHED_VAR_NAME} %{MATCHED_VAR}'"
SecRule ARGS:key2[] "@contains newValue" "id:11,phase:2,pass,setvar:'tx.macro_exp_var=%{ARGS_POST.key2[]}',chain"
	SecRule TX:macro_exp_var "@contains newValue"
SecRule ARGS_POST:key2[name] "@contains PaYlOaD" "id:12,phase:2,pass,log,logdata:'Message from rule 12: %{MATCHED_VAR_NAME}, macro expansion: %{ARGS_POST.key2[name]}'"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "coraza",
		Description: "Test that counting ARGS and ARGS_NAMES covers query string and body together",
		Enabled:     true,
		Name:        "variables_args_count.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "args_count",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/index.php?id=1&a=1",
							Method:  "POST",
							Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
							Data:    "id=2&b=1",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    []int{20, 21, 22, 24},
							NonTriggeredRules: []int{23, 25},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule &ARGS "@gt 3" "id:20,phase:2,pass,log"
SecRule &ARGS:id "@gt 1" "id:21,phase:2,pass,log"
SecRule &ARGS_NAMES "@gt 3" "id:22,phase:2,pass,log"
SecRule &ARGS:b "@eq 0" "id:23,phase:2,pass,log"
SecRule &ARGS "@eq 4" "id:24,phase:2,pass,log,setvar:tx.hits=+1"
SecRule TX:hits "@gt 1" "id:25,phase:3,pass,log"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "jptosso",
		Description: "REQUEST_BODY_LENGTH is the buffered body size for any body format",
		Enabled:     true,
		Name:        "request_body_length.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "request_body_length",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/index.php",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "application/json",
							},
							Data: `{"a":"bcd"}`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{10},
							LogContains:    `REQUEST_BODY_LENGTH=11`,
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/index.php",
							Method: "POST",
							Headers: map[string]string{
								"content-type": "text/plain",
							},
							Data: `plain text`,
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{10},
							LogContains:    `REQUEST_BODY_LENGTH=10`,
						},
					},
				},
			},
		},
	},
	Rules: `
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:content-type "@beginsWith application/json" "id:1,phase:1,pass,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_BODY_LENGTH "@gt 0" "id:10,phase:2,pass,log,logdata:'REQUEST_BODY_LENGTH=%{REQUEST_BODY_LENGTH}'"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "ours",
		Description: "Regex and name keys with capitals select the collection entries they spell",
		Enabled:     true,
		Name:        "variables_key_case.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "key with capitals or upper-case escapes",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:    "/login?next=https://evil.example/&returnUrl=https://evil.example/",
							Method: "GET",
							Headers: map[string]string{
								"X-Return-Url":      "https://evil.example/",
								"X-Forwarded-Host":  "<script>",
								"X-Forwarded-Other": "ok",
							},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{
								1,
								2,
								3,
								4,
								5,
								6,
							},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule ARGS:/^next$/ "@rx ^https?://" "id:1,phase:2,pass,log"
SecRule ARGS:returnUrl "@rx ^https?://" "id:2,phase:2,pass,log"
SecRule ARGS:/^returnUrl$/ "@rx ^https?://" "id:3,phase:2,pass,log"
SecRule REQUEST_HEADERS:/^X-Return-Url$/ "@rx ^https?://" "id:4,phase:2,pass,log"
SecRule ARGS_NAMES:returnUrl "@rx ." "id:5,phase:2,pass,log"
SecRule REQUEST_HEADERS:/^X-Forwarded-\S+$/ "@rx <" "id:6,phase:2,pass,log"
`,
})

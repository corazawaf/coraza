// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"strings"

	"github.com/corazawaf/coraza/v3/testing/profile"
)

// The sanitize* actions mask values in both logs. NoAuditLogContains
// renders the record with every built-in formatter, so these tests also check
// that redaction happens before any formatter sees the data.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "ayushsinha322",
		Description: "sanitize* actions mask arguments and headers in the audit log and the error log",
		Enabled:     true,
		Name:        "sanitize.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "query argument is masked and still inspected, other arguments stay visible",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/login?user=bob&password=hunter22"},
				Output: profile.ExpectedOutput{
					TriggeredRules:     []int{10},
					AuditLogContains:   "user=bob&password=**sanitized**",
					NoAuditLogContains: "hunter22",
				},
			}}},
		},
		{
			Title: "the log data of a rule that matched a sanitized argument is masked, its message is text of the rule and stays",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/login?password=hunter22"},
				Output: profile.ExpectedOutput{
					AuditLogContains: `[msg "password seen"] [data "**sanitized**"]`,
				},
			}}},
		},
		{
			Title: "error log lines do not have the value, in the log data or in the URI",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/login?password=hunter22"},
				Output: profile.ExpectedOutput{
					TriggeredRules: []int{10},
					LogContains:    `[uri "/login?password=**sanitized**"]`,
					NoLogContains:  "hunter22",
				},
			}}},
		},
		{
			Title: "a macro that names a sanitized value is masked in the entry of a rule that matched something else",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:     "/macro?password=macropw66",
					Headers: map[string]string{"Authorization": "Bearer macropw66"},
				},
				Output: profile.ExpectedOutput{
					TriggeredRules:     []int{21, 22},
					LogContains:        `[msg "**sanitized**"] [data "path /macro"]`,
					NoLogContains:      "macropw66",
					NoAuditLogContains: "macropw66",
				},
			}}},
		},
		{
			Title: "url-encoded body argument is masked",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:    "/login",
					Method: "POST",
					Headers: map[string]string{
						"Content-Type": "application/x-www-form-urlencoded",
					},
					Data: "user=bob&password=hunter33",
				},
				Output: profile.ExpectedOutput{
					AuditLogContains:   "user=bob&password=**sanitized**",
					NoAuditLogContains: "hunter33",
				},
			}}},
		},
		{
			Title: "json body argument is masked",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:    "/login",
					Method: "POST",
					Headers: map[string]string{
						"Content-Type": "application/json",
					},
					Data: `{"user":"bob","password":"jsonpw77"}`,
				},
				Output: profile.ExpectedOutput{
					AuditLogContains:   `"password":"**sanitized**"`,
					NoAuditLogContains: "jsonpw77",
				},
			}}},
		},
		{
			Title: "json value is masked however it is escaped",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:    "/login",
					Method: "POST",
					Headers: map[string]string{
						"Content-Type": "application/json",
					},
					Data: `{"user":"bob","password":"esc\"aped77\u0041"}`,
				},
				Output: profile.ExpectedOutput{
					AuditLogContains:   `"password":"**sanitized**"`,
					NoAuditLogContains: "aped77",
				},
			}}},
		},
		{
			Title: "a json array under a sanitized name is masked whole, and its length is not taken for a value",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:    "/login",
					Method: "POST",
					Headers: map[string]string{
						"Content-Type": "application/json",
					},
					Data: `{"amount":"1200","password":["a1secret","b2secret"]}`,
				},
				Output: profile.ExpectedOutput{
					TriggeredRules:     []int{23},
					LogContains:        `[data "amount=1200"]`,
					NoLogContains:      "secret",
					AuditLogContains:   `{"amount":"1200","password":"**sanitized**"}`,
					NoAuditLogContains: "1secret",
				},
			}}},
		},
		{
			Title: "a multipart body without a sanitized argument stays",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:    "/login",
					Method: "POST",
					Headers: map[string]string{
						"Content-Type": "multipart/form-data; boundary=X",
					},
					Data: "--X\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nplainbob\r\n--X--\r\n",
				},
				Output: profile.ExpectedOutput{
					AuditLogContains: `plainbob\r\n--X--`,
				},
			}}},
		},
		{
			Title: "another body field with the same value is left alone",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:    "/login",
					Method: "POST",
					Headers: map[string]string{
						"Content-Type": "application/json",
					},
					Data: `{"password":"dup88","note":"dup88"}`,
				},
				Output: profile.ExpectedOutput{
					AuditLogContains: `{"password":"**sanitized**","note":"dup88"}`,
				},
			}}},
		},
		{
			Title: "a json body over the masking budget is masked whole",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:    "/login",
					Method: "POST",
					Headers: map[string]string{
						"Content-Type": "application/json",
					},
					// Every array element repeats the long name in its key.
					Data: `{"user":"bob","` + strings.Repeat("k", 5000) + `":[` + strings.Repeat("1,", 2000) + `1],"password":"budget77"}`,
				},
				Output: profile.ExpectedOutput{
					AuditLogContains:   "\n**sanitized**\n",
					NoAuditLogContains: "budget77",
				},
			}}},
		},
		{
			Title: "a body that cannot be walked does not hide the entries of other rules",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:    "/login?q=attackpayload",
					Method: "POST",
					Headers: map[string]string{
						"Content-Type": "application/json",
					},
					Data: `{"a":`,
				},
				Output: profile.ExpectedOutput{
					AuditLogContains: `[data "q attackpayload"]`,
				},
			}}},
		},
		{
			Title: "a multipart body that holds a sanitized argument is masked whole",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:    "/login",
					Method: "POST",
					Headers: map[string]string{
						"Content-Type": "multipart/form-data; boundary=X",
					},
					Data: "--X\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nmultipw99\r\n--X--\r\n",
				},
				Output: profile.ExpectedOutput{
					AuditLogContains:   "\n**sanitized**\n",
					NoAuditLogContains: "multipw99",
				},
			}}},
		},
		{
			Title: "a rule that transformed the whole body cannot log the value",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:    "/login",
					Method: "POST",
					Headers: map[string]string{
						"Content-Type": "application/x-www-form-urlencoded",
					},
					Data: "user=a&password=HunterTwo",
				},
				Output: profile.ExpectedOutput{
					TriggeredRules:     []int{17},
					AuditLogContains:   "user=a&password=**sanitized**",
					NoAuditLogContains: "huntertwo",
				},
			}}},
		},
		{
			Title: "a captured part of a sanitized value is masked",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/login?password=xxHUNTERyy"},
				Output: profile.ExpectedOutput{
					TriggeredRules:     []int{16},
					NoAuditLogContains: "HUNTER",
				},
			}}},
		},
		{
			Title: "a chain is masked when one of its links matched a sanitized value",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/login?password=chainpw55"},
				Output: profile.ExpectedOutput{
					TriggeredRules:     []int{19},
					NoAuditLogContains: "chainpw55",
				},
			}}},
		},
		{
			Title: "the entry of another argument with the same value stays readable",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/?password=%3Cscript%3E&q=%3Cscript%3Ealert(1)"},
				Output: profile.ExpectedOutput{
					// The rule matched both arguments. Only the entry of the
					// sanitized one, which ends after the tag, is masked.
					AuditLogContains:   `"script <script>alert(1)"]`,
					NoAuditLogContains: `script <script>"`,
				},
			}}},
		},
		{
			Title: "a value changed by a transformation is masked in log data",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/login?password=encodeme1"},
				Output: profile.ExpectedOutput{
					TriggeredRules:     []int{11},
					AuditLogContains:   `[data "**sanitized**"]`,
					NoAuditLogContains: "ZW5jb2RlbWUx",
				},
			}}},
		},
		{
			Title: "path argument is masked in the URI however it is encoded",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:      "/reset/p%40thsecret9/confirm",
					PathArgs: map[string]string{"token": "p@thsecret9"},
				},
				Output: profile.ExpectedOutput{
					AuditLogContains:   "/reset/**sanitized**/confirm",
					NoAuditLogContains: "thsecret9",
				},
			}}},
		},
		{
			Title: "path argument inside a segment is masked where it appears",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:      "/files/report-abc12345.pdf",
					PathArgs: map[string]string{"token": "abc12345"},
				},
				Output: profile.ExpectedOutput{
					AuditLogContains:   "/files/report-**sanitized**.pdf",
					NoAuditLogContains: "abc12345",
				},
			}}},
		},
		{
			Title: "the value of a path argument is not masked in the query",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:      "/k/abcd1234?next=abcd1234",
					PathArgs: map[string]string{"token": "abcd1234"},
				},
				Output: profile.ExpectedOutput{
					AuditLogContains: "/k/**sanitized**?next=abcd1234",
				},
			}}},
		},
		{
			Title: "sanitizeMatched masks a matched path argument",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:      "/users/key-55501",
					PathArgs: map[string]string{"id": "key-55501"},
				},
				Output: profile.ExpectedOutput{
					AuditLogContains:   "/users/**sanitized**",
					NoAuditLogContains: "55501",
				},
			}}},
		},
		{
			Title: "argument names are compared case-insensitively",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/?PassWord=caseval1"},
				Output: profile.ExpectedOutput{
					AuditLogContains:   "PassWord=**sanitized**",
					NoAuditLogContains: "caseval1",
				},
			}}},
		},
		{
			Title: "an encoded argument name is matched after decoding",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/?pass%77ord=enc0ded1"},
				Output: profile.ExpectedOutput{
					AuditLogContains:   "pass%77ord=**sanitized**",
					NoAuditLogContains: "enc0ded1",
				},
			}}},
		},
		{
			Title: "repeated arguments are all masked",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/?password=first1&password=second2"},
				Output: profile.ExpectedOutput{
					AuditLogContains:   "password=**sanitized**&password=**sanitized**",
					NoAuditLogContains: "second2",
				},
			}}},
		},
		{
			Title: "request header is masked",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:     "/",
					Headers: map[string]string{"Authorization": "Bearer tok3nvalue"},
				},
				Output: profile.ExpectedOutput{
					AuditLogContains:   "authorization: **sanitized**",
					NoAuditLogContains: "tok3nvalue",
				},
			}}},
		},
		{
			Title: "response header is masked",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/"},
				Output: profile.ExpectedOutput{
					// The harness sends Output.Headers as the response headers.
					Headers:            map[string]string{"Set-Cookie": "sid=c00kie42"},
					AuditLogContains:   "set-cookie: **sanitized**",
					NoAuditLogContains: "c00kie42",
				},
			}}},
		},
		{
			Title: "the cookies of a sanitized Cookie header are masked in the entry of a rule",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:     "/",
					Headers: map[string]string{"Cookie": "sess=SECRETTOKEN; a=b"},
				},
				Output: profile.ExpectedOutput{
					TriggeredRules:     []int{15},
					AuditLogContains:   "cookie: **sanitized**",
					NoAuditLogContains: "SECRETTOKEN",
				},
			}}},
		},
		{
			Title: "a sanitized argument that the response body repeats is masked",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/?password=echoed123"},
				Output: profile.ExpectedOutput{
					// The harness sends Output.Data as the response body. The rule
					// that matched RESPONSE_BODY logs it as well.
					Headers:            map[string]string{"Content-Type": "text/plain"},
					Data:               "you sent echoed123",
					TriggeredRules:     []int{18},
					AuditLogContains:   "you sent **sanitized**",
					NoAuditLogContains: "echoed123",
				},
			}}},
		},
		{
			Title: "the cookie of a sanitized Set-Cookie header is masked in the response body",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/"},
				Output: profile.ExpectedOutput{
					Headers: map[string]string{
						"Content-Type": "text/plain",
						"Set-Cookie":   "sid=c00kie43; Path=/",
					},
					Data:               `{"token":"c00kie43"}`,
					AuditLogContains:   `{"token":"**sanitized**"}`,
					NoAuditLogContains: "c00kie43",
				},
			}}},
		},
		{
			Title: "a cookie of a sanitized Cookie header that the response body repeats is masked",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:     "/",
					Headers: map[string]string{"Cookie": "sid=reqc00kie77; theme=dark"},
				},
				Output: profile.ExpectedOutput{
					Headers:            map[string]string{"Content-Type": "text/plain"},
					Data:               "session reqc00kie77",
					AuditLogContains:   "session **sanitized**",
					NoAuditLogContains: "reqc00kie77",
				},
			}}},
		},
		{
			Title: "a value shorter than four bytes is not looked for in the response body",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/?password=abc"},
				Output: profile.ExpectedOutput{
					Headers:          map[string]string{"Content-Type": "text/plain"},
					Data:             "easy as abc",
					AuditLogContains: "easy as abc",
				},
			}}},
		},
		{
			Title: "sanitizeMatched masks the argument found by ARGS_NAMES",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/?mysecret=val777&q=plain"},
				Output: profile.ExpectedOutput{
					AuditLogContains:   "mysecret=**sanitized**&q=plain",
					NoAuditLogContains: "val777",
				},
			}}},
		},
		{
			Title: "sanitizeMatched masks a matched request header",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:     "/",
					Headers: map[string]string{"X-Api-Key": "k3y999"},
				},
				Output: profile.ExpectedOutput{
					AuditLogContains:   "x-api-key: **sanitized**",
					NoAuditLogContains: "k3y999",
				},
			}}},
		},
		{
			Title: "sanitizeMatched on another variable masks nothing",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/item?id=plain42"},
				Output: profile.ExpectedOutput{
					TriggeredRules:   []int{40},
					AuditLogContains: "id=plain42",
				},
			}}},
		},
	},
	Rules: `
SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecAuditLogParts ABCEFHKZ
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
SecAction "id:2,phase:1,pass,nolog,sanitizeArg:password,sanitizeArg:json.password,sanitizeArg:token,sanitizeRequestHeader:Authorization,sanitizeRequestHeader:Cookie"
SecAction "id:3,phase:3,pass,nolog,sanitizeResponseHeader:Set-Cookie"
SecRule ARGS:password "@beginsWith hunt" "id:10,phase:2,pass,log,msg:'password seen',logdata:'Matched Data: %{MATCHED_VAR} found within %{MATCHED_VAR_NAME}'"
SecRule ARGS:password "@beginsWith ZW5j" "id:11,phase:2,pass,log,t:none,t:base64Encode,msg:'encoded password seen',logdata:'encoded %{MATCHED_VAR}'"
SecRule ARGS "@contains <script" "id:13,phase:2,pass,log,msg:'script seen',logdata:'script %{MATCHED_VAR}'"
SecRule ARGS:q "@beginsWith attack" "id:14,phase:2,pass,log,msg:'attack seen',logdata:'q %{MATCHED_VAR}'"
SecRule REQUEST_COOKIES "@contains SECRET" "id:15,phase:1,pass,log,msg:'cookie seen',logdata:'%{MATCHED_VAR}'"
SecRule ARGS:password "@rx ([A-Z]{6})" "id:16,phase:2,pass,log,capture,msg:'capture seen',logdata:'Matched Data: %{TX.1} found within %{MATCHED_VAR_NAME}'"
SecRule REQUEST_BODY "@contains password" "id:17,phase:2,pass,log,t:none,t:lowercase,msg:'body seen',logdata:'%{MATCHED_VAR}'"
SecRule RESPONSE_BODY "@contains you sent" "id:18,phase:4,pass,log,msg:'echo seen',logdata:'%{MATCHED_VAR}'"
SecRule REQUEST_METHOD "@streq GET" "id:19,phase:2,pass,log,chain,msg:'chain seen',logdata:'chain %{MATCHED_VAR}'"
    SecRule ARGS:password "@beginsWith chain"
SecRule REQUEST_FILENAME "@streq /macro" "id:21,phase:2,pass,log,msg:'pw %{ARGS.password}',logdata:'path %{MATCHED_VAR}'"
SecRule REQUEST_FILENAME "@streq /macro" "id:22,phase:2,pass,log,msg:'header seen',logdata:'%{REQUEST_HEADERS.authorization}'"
SecRule ARGS:json.amount|ARGS:json.password.0 "@rx ." "id:23,phase:2,pass,log,msg:'amount seen',logdata:'amount=%{MATCHED_VAR}'"
SecRule ARGS_NAMES "@contains secret" "id:20,phase:2,pass,nolog,sanitizeMatched"
SecRule REQUEST_HEADERS:X-Api-Key "@rx ." "id:30,phase:1,pass,nolog,sanitizeMatched"
SecRule REQUEST_FILENAME "@streq /item" "id:40,phase:1,pass,log,sanitizeMatched"
SecRule ARGS_PATH:id "@beginsWith key-" "id:50,phase:1,pass,nolog,sanitizeMatched"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "ayushsinha322",
		Description: "without sanitize* actions the audit log keeps the original values",
		Enabled:     true,
		Name:        "sanitize_absent.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "values are logged unchanged",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:     "/login?password=visible1",
					Headers: map[string]string{"Authorization": "Bearer visible2"},
				},
				Output: profile.ExpectedOutput{
					AuditLogContains: "password=visible1",
				},
			}}},
		},
	},
	Rules: `
SecRuleEngine On
SecAuditLogParts ABCFHKZ
`,
})

// The parser drops arguments past SecArgumentsLimit, so ARGS does not have them.
// They are masked by their position in the URI and the body, which does not
// depend on ARGS.
var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "ayushsinha322",
		Description: "sanitized arguments past SecArgumentsLimit are still masked",
		Enabled:     true,
		Name:        "sanitize_limit.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "an argument past the limit is masked in the URI and in the entry of a rule that matched the URI",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{URI: "/over?p=a%31&p=b%32&p=c%33"},
				Output: profile.ExpectedOutput{
					TriggeredRules:     []int{10},
					AuditLogContains:   "/over?p=**sanitized**&p=**sanitized**&p=**sanitized**",
					NoAuditLogContains: "c%33",
				},
			}}},
		},
		{
			Title: "an argument dropped at the limit is masked in a url-encoded body",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:    "/login",
					Method: "POST",
					Headers: map[string]string{
						"Content-Type": "application/x-www-form-urlencoded",
					},
					Data: "a=x&b=y&p=%68unter22",
				},
				Output: profile.ExpectedOutput{
					AuditLogContains:   "a=x&b=y&p=**sanitized**",
					NoAuditLogContains: "unter22",
				},
			}}},
		},
		{
			Title: "an argument dropped at the limit is masked in a json body",
			Stages: []profile.Stage{{Stage: profile.SubStage{
				Input: profile.StageInput{
					URI:    "/login",
					Method: "POST",
					Headers: map[string]string{
						"Content-Type": "application/json",
					},
					Data: `{"a":"x","b":"y","p":"hunt\/er22"}`,
				},
				Output: profile.ExpectedOutput{
					AuditLogContains:   `{"a":"x","b":"y","p":"**sanitized**"}`,
					NoAuditLogContains: "er22",
				},
			}}},
		},
	},
	Rules: `
SecRuleEngine On
SecRequestBodyAccess On
SecAuditLogParts ABCFHKZ
SecArgumentsLimit 2
SecRule REQUEST_HEADERS:Content-Type "^application/json" "id:2,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
SecAction "id:1,phase:1,pass,nolog,sanitizeArg:p,sanitizeArg:json.p"
SecRule REQUEST_URI "@contains /over" "id:10,phase:1,pass,log,msg:'uri seen',logdata:'uri %{REQUEST_URI}'"
`,
})

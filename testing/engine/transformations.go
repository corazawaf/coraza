// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"crypto/fips140"

	"github.com/corazawaf/coraza/v3/testing/profile"
)

// Rules 777 and 778 rely on t:md5, which is unavailable when the binary runs in FIPS 140-3 mode:
// the transformation errors out, the untransformed value reaches the operator, and the rules no
// longer match.
//
// These are functions rather than an init() because package-level variables are initialized before
// init() runs, so an init() would be too late to affect the registered profile below.
func md5TriggeredRules() []int {
	if fips140.Enabled() {
		return []int{942101}
	}
	return []int{777, 778, 942101}
}

func md5NonTriggeredRules() []int {
	if fips140.Enabled() {
		return []int{777, 778}
	}
	return nil
}

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "jptosso",
		Description: "Test if the transformations work",
		Enabled:     true,
		Name:        "transformations.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "transformations",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/unittests@coreruleset.org\"%20sleep(10.to_i)%20",
							Headers: map[string]string{
								"test":  "1234",
								"test2": "456",
							},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules:    md5TriggeredRules(),
							NonTriggeredRules: md5NonTriggeredRules(),
						},
					},
				},
				{
					// @pm decodes the |hex| notation
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/?q=xxABCDFxx",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{805},
						},
					},
				},
				{
					// the exact-match fast path of @rx stores the capture
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/xmlrpc.php",
							Headers: map[string]string{"x-cap": "/index.html"},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{808},
						},
					},
				},
				{
					// text with no digit reaches validateNid cl without panicking
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/?q=........",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{804},
						},
					},
				},
				{
					// bytes above 0x7f keep their value through t:lowercase
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/?q=%c6%bc",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{791},
						},
					},
				},
				{
					// a stream suffix on a middle path part is removed
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/?f=.ssh%3A%3A%24INDEX_ALLOCATION/id_rsa",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{783},
						},
					},
				},
				{
					// a drive letter followed by ".." keeps the ".."
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/?q=C%3A..%5Csecret.txt",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{802},
						},
					},
				},
				{
					// a blank first part keeps its slash
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/?q=%20/tmp/x",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{803},
						},
					},
				},
				{
					// a line comment ends at the line feed
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/?q=1%20--%20x%0AUNION/**/SELECT%20p",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{809},
						},
					},
				},
				{
					// a comment right after another comment is removed too
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/?q=1+UNION/**//**/SELECT+x",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{786},
						},
					},
				},
				{
					// a /* comment ends only at */, not at -->
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/?q=1%20UNION/*--%3E*/SELECT%20p",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{810},
						},
					},
				},
				{
					// a stray 0xA0 byte is whitespace
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/?q=eval%A0(1)",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{780},
						},
					},
				},
				{
					// overlong slash (C0 AF) still reaches the path rule
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/?q=..%c0%af",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{790},
						},
					},
				},
				{
					// a byte that is not valid UTF-8 passes through utf8toUnicode unchanged
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/?q=x%A0y",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{800},
						},
					},
				},
				{
					// a decoded value as long as the input is still evaluated under multiMatch:
					// "&lt;script>&nGt;&nGt;&nGt;" decodes to "<script>≫⃒≫⃒≫⃒", 26 bytes each
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/?h=%26lt%3Bscript%3E%26nGt%3B%26nGt%3B%26nGt%3B",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{811},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REQUEST_HEADERS:test "81dc9bdb52d04dc20036dbd8313ed055" "id:777, phase:1, log, multiMatch, t:none, t:md5, t:hexEncode"
SecRule REQUEST_HEADERS:test2 "@eq 32" "id:778, phase:1, log, t:none, t:md5, t:hexEncode, t:length"

SecRule REQUEST_BASENAME "@gt 10" "id:942101,phase:1,block,capture,t:none,t:utf8toUnicode,t:urlDecodeUni,t:removeNulls,t:length, log"

SecRule ARGS:q "@pm A|42|C|44|F" "id:805, phase:1, pass, log"

SecRxPreFilter On
SecRule REQUEST_HEADERS:x-cap "@rx ^.*$" "id:806,phase:1,pass,capture,nolog"
SecRule REQUEST_FILENAME "@rx ^/xmlrpc\.php$" "id:807,phase:1,pass,capture,nolog,setvar:'tx.got=%{tx.0}'"
SecRule TX:got "@streq /xmlrpc.php" "id:808,phase:1,pass,log"

SecRule ARGS:q "!@validateNid cl ^[0-9kK.-]{8,12}$" "id:804, phase:1, pass, log"

SecRule ARGS:q "@rx \xbc$" "id:791, phase:1, log, t:none, t:lowercase"

SecRule ARGS:f "@contains .ssh/" "id:783, phase:1, log, t:none, t:normalizePathWin"

SecRule ARGS:q "@contains ../" "id:802, phase:1, pass, log, t:none, t:normalizePathWin"

SecRule ARGS:q "@beginsWith /tmp/" "id:803, phase:1, pass, log, t:none, t:normalizePathWin"

SecRule ARGS:q "@rx (?i)union\s*select" "id:809, phase:1, pass, log, t:none, t:removeComments"

SecRule ARGS:q "@rx (?i)union\s*select" "id:786, phase:1, log, t:none, t:removeComments"

SecRule ARGS:q "@rx (?i)union\s*select" "id:810, phase:1, pass, log, t:none, t:removeComments"

SecRule ARGS:q "@rx ^eval\(" "id:780, phase:1, log, t:none, t:removeWhitespace"

SecRule ARGS:q "@contains ../" "id:790, phase:1, log, t:none, t:utf8toUnicode, t:urlDecodeUni"

SecRule ARGS:q "@streq 78a079" "id:800, phase:1, pass, log, t:none, t:utf8toUnicode, t:urlDecodeUni, t:hexEncode"

SecRule ARGS:h "@contains <script>" "id:811, phase:1, pass, log, t:none, t:htmlEntityDecode, multiMatch"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "m4tteoP",
		Description: "Test if multiMatch does not matches multiple time the same unchanged variable",
		Enabled:     true,
		Name:        "transformations_multimatch.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "transformations_multimatch",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/this_very_specific_uri",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{1, 11},
						},
					},
				},
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/this_very_specific_URI",
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{2, 12},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REQUEST_URI "@rx this_very_specific_uri" "id:1, phase:1, pass, log, t:urlDecodeUni, t:removeNulls, t:lowercase,\
multiMatch, setvar:'tx.matched_times=+1'"

SecRule REQUEST_URI "@rx this_very_specific" \
    "id:2, phase:1, pass, log,\
    t:lowercase,\
    multiMatch,\
    setvar:'tx.matched_times2=+1'"

SecRule TX:matched_times "@eq 1" "id:11, phase:1, pass, log, t:none"
SecRule TX:matched_times2 "@eq 2" "id:12, phase:1, pass, log, t:none"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "contributor",
		Description: "Test that t:None in any letter case clears earlier transformations",
		Enabled:     true,
		Name:        "transformations_none_case.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "none in capital letters",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI:     "/",
							Headers: map[string]string{"test2": "456"},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{779},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REQUEST_HEADERS:test2 "@streq 456" "id:779, phase:1, log, t:length, t:None"
`,
})

var _ = profile.RegisterProfile(profile.Profile{
	Meta: profile.Meta{
		Author:      "jha-pravin",
		Description: "Test escapeSeqDecode with ANSI-C unicode escapes",
		Enabled:     true,
		Name:        "escape_seq_decode_unicode.yaml",
	},
	Tests: []profile.Test{
		{
			Title: "escapeSeqDecode decodes \\uXXXX and \\UXXXXXXXX sequences",
			Stages: []profile.Stage{
				{
					Stage: profile.SubStage{
						Input: profile.StageInput{
							URI: "/test",
							Headers: map[string]string{
								"X-Payload-U4": `\u003cscript\u003e`,
								"X-Payload-U8": `\U0000003cscript\U0000003e`,
							},
						},
						Output: profile.ExpectedOutput{
							TriggeredRules: []int{2001, 2002},
						},
					},
				},
			},
		},
	},
	Rules: `
SecRule REQUEST_HEADERS:X-Payload-U4 "@contains <script>" "id:2001,phase:1,pass,log,t:none,t:escapeSeqDecode"
SecRule REQUEST_HEADERS:X-Payload-U8 "@contains <script>" "id:2002,phase:1,pass,log,t:none,t:escapeSeqDecode"
`,
})

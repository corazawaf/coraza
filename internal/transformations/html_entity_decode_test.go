// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import "testing"

func TestHTMLEntityDecode(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		want        string
		wantChanged bool
	}{
		{
			name:        "plain text unchanged",
			input:       "hello world",
			want:        "hello world",
			wantChanged: false,
		},
		{
			name:        "lowercase and uppercase legacy entities",
			input:       "&lt;&LT;&gt;&GT;&amp;&AMP;&quot;&QUOT;&nbsp;",
			want:        "<<>>&&\"\"\u00a0",
			wantChanged: true,
		},
		{
			name:        "mixed case lt and gt",
			input:       "&lT;iframe src=//example.com&gT;",
			want:        "<iframe src=//example.com>",
			wantChanged: true,
		},
		{
			name:        "title case Lt and Gt decode to angle brackets not double-angle",
			input:       "&Lt;script&Gt;",
			want:        "<script>",
			wantChanged: true,
		},
		{
			name:        "mixed case quot amp nbsp",
			input:       "&qUot;&Quot;&aMp;&nBsp;&NBSP;",
			want:        "\"\"&\u00a0\u00a0",
			wantChanged: true,
		},
		{
			name:        "mixed case without semicolon for legacy entities",
			input:       "&lTiframe&gT &aMp &qUot &lT2",
			want:        "&lTiframe> & \" <2",
			wantChanged: true,
		},
		{
			name:        "nbsp without semicolon decodes case-insensitively",
			input:       "foo &nBsp bar &NBSP",
			want:        "foo \u00a0 bar \u00a0",
			wantChanged: true,
		},
		{
			name:        "followed by equals decodes like lowercase",
			input:       "a=1&lT=2&aMp=3&qUot=x",
			want:        "a=1<=2&=3\"=x",
			wantChanged: true,
		},
		{
			name:        "other HTML5 entities and numeric references preserved",
			input:       "&copy;&#60;&#x3e;",
			want:        "\u00a9<>",
			wantChanged: true,
		},
		{
			name:        "same-length decoded output reports changed for mixed-case nbsp",
			input:       "&nBsp&nLt;&nLt;&nLt;",
			want:        "\u00a0\u226a\u20d2\u226a\u20d2\u226a\u20d2",
			wantChanged: true,
		},
		{
			name:        "same-length decoded output reports changed for lowercase nbsp",
			input:       "&nbsp&nLt;&nLt;&nLt;",
			want:        "\u00a0\u226a\u20d2\u226a\u20d2\u226a\u20d2",
			wantChanged: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, changed, err := htmlEntityDecode(tc.input)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("htmlEntityDecode(%q) = %q, want %q", tc.input, got, tc.want)
			}
			if changed != tc.wantChanged {
				t.Errorf("htmlEntityDecode(%q) changed = %v, want %v", tc.input, changed, tc.wantChanged)
			}
		})
	}
}

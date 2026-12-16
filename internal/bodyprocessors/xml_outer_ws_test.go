// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"strings"
	"testing"
)

func TestXMLTextOuterWhitespace(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string // a value that must be stored, as the application receives it
	}{
		{"leading line feed", "<log><name>\nenv</name></log>", "\nenv"},
		{"leading entity", "<log><name>&#13;&#10;env</name></log>", "\r\nenv"},
		{"leading line feed then cdata", "<log><name>\n<![CDATA[env]]></name></log>", "\nenv"},
		{"line feed inside cdata", "<log><name>app<![CDATA[\nenv]]></name></log>", "app\nenv"},
		{"line feed before cdata", "<log><name>app\n<![CDATA[env]]></name></log>", "app\nenv"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, contents, err := readXML(strings.NewReader(tc.input))
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range contents {
				if c == tc.want {
					return
				}
			}
			t.Errorf("want %q among %q", tc.want, contents)
		})
	}
}

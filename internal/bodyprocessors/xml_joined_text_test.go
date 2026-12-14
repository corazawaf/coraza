// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package bodyprocessors

import (
	"strings"
	"testing"
)

// Text cut by tags, comments or CDATA is also given as one joined value per element.
func TestReadXMLJoinsTextCutByMarkup(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"empty child", `<p><c>scr<x/>ipt</c></p>`, "script"},
		{"child with text skipped", `<p><c>scr<x>junk</x>ipt</c></p>`, "script"},
		{"cdata", `<p><c>scr<![CDATA[ipt>al]]>ert</c></p>`, "script>alert"},
		{"comment", `<p><c>scr<!---->ipt</c></p>`, "script"},
		{"processing instruction", `<p><c>scr<?x?>ipt</c></p>`, "script"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, content, err := readXML(strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range content {
				if c == tc.want {
					return
				}
			}
			t.Errorf("want a value %q in %q", tc.want, content)
		})
	}
}

// A single text piece keeps exactly the values it had.
func TestReadXMLSingleTextUnchanged(t *testing.T) {
	_, content, err := readXML(strings.NewReader(`<p><c> a </c><d>b</d><e>a <b>x</b> c</e></p>`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(content, "|") != "a|b|a|x|c" {
		t.Errorf("got %q", content)
	}
}
